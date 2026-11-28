# test_freeipa.py

import base64
import json
import re
import struct
import threading
import time

from types import SimpleNamespace

import pytest
import requests

from ldap3.core.exceptions import LDAPSocketOpenError

from data.plugins.freeipa import (
    BackendError,
    ERR_ALREADY_ACTIVE, ERR_ALREADY_INACTIVE, ERR_ATTR_VALUE_NOT_FOUND,
    ERR_EMPTY_RESULT,
    ERR_COLLISION, ERR_DUPLICATE, ERR_EMPTY_MODLIST, ERR_NOT_FOUND,
    ERR_VALIDATION, DOCUMENT_ATTRIBUTE, ID_ATTRIBUTE, SCIM_CLASS,
    SRAM_GROUP_EXTENSION, SRAM_USER_EXTENSION,
    FreeIPAClient, FreeIPADirectory, FreeIPAError, FreeIPAGroupPlugin,
    FreeIPAPlugin, FreeIPAUserPlugin, IDAllocator,
    first, numbers, ssh_keys, start_reconciler, user_attributes,
    valid_ssh_key
)

HEADERS = {'x-api-key': 'secret'}


def ssh_key(comment='me@host'):
    blob = struct.pack('>I', 11) + b'ssh-ed25519' + b'\x00' * 36
    return f"ssh-ed25519 {base64.b64encode(blob).decode()} {comment}"


SCIM_FIELDS = (ID_ATTRIBUTE, DOCUMENT_ATTRIBUTE)
ERR_NOT_ALLOWED = 4205


class FakeIPA(object):
    """In-memory FreeIPA, following the behaviour of ipaserver/plugins.

    Includes what the real server does with the SCIM fields: extra object
    classes are ignored on add, the fields are refused without the class,
    user_stage refuses a user that still has them (and drops the class), and
    renaming a stage user reports "not found" although it worked.
    """

    def __init__(self):
        self.users = {}
        self.stage = {}
        self.groups = {}
        self.calls = []
        self.next_id = 1000

    def call(self, method, *args, **options):
        self.calls.append(method)
        return getattr(self, method)(*args, **options)

    def not_found(self, name):
        raise FreeIPAError(ERR_NOT_FOUND, f"{name}: not found")

    @staticmethod
    def raw(options):
        """setattr/addattr as (attribute, value) pairs."""
        return [
            tuple(item.split('=', 1))
            for item in options.pop('setattr', []) + options.pop('addattr', [])
        ]

    @staticmethod
    def refuse_fields(classes, raw):
        for attr, value in raw:
            if attr in SCIM_FIELDS and value and SCIM_CLASS not in classes:
                raise FreeIPAError(
                    ERR_NOT_ALLOWED, f'attribute "{attr}" not allowed'
                )

    def added(self, options):
        """Entry for an add command: extra classes are ignored."""
        raw = self.raw(options)
        self.refuse_fields(set(), raw)
        return options | {'objectclass': ['top']}

    def modify(self, container, name, options):
        entry = container[name]
        new_name = options.pop('rename', name)
        raw = self.raw(options)

        classes = set(entry.get('objectclass', []))
        new_classes = {v for a, v in raw if a == 'objectclass'} - classes
        self.refuse_fields(classes | new_classes, raw)

        changes = {k: v for k, v in options.items() if entry.get(k) != v}
        fields = {a: v for a, v in raw if a != 'objectclass'}
        changed_fields = {
            a: v for a, v in fields.items() if entry.get(a, '') != v
        }
        if not changes and not changed_fields and not new_classes \
                and new_name == name:
            raise FreeIPAError(ERR_EMPTY_MODLIST, "no modifications")

        entry.update(changes)
        for attr, value in changed_fields.items():
            if value:
                entry[attr] = value
            else:
                entry.pop(attr, None)
        if new_classes:
            entry['objectclass'] = sorted(classes | new_classes)

        if new_name != name:
            container[new_name] = container.pop(name)
            for group in self.groups.values():
                if name in group['member_user']:
                    group['member_user'].remove(name)
                    group['member_user'].append(new_name)
        return {'result': entry}

    def user_show(self, name, **_):
        if name not in self.users:
            self.not_found(name)
        return {'result': dict(self.users[name])}

    def stageuser_show(self, name, **_):
        if name not in self.stage:
            self.not_found(name)
        return {'result': dict(self.stage[name])}

    def stageuser_add(self, name, **options):
        if not options.get('givenname') or not options.get('sn'):
            raise FreeIPAError(3007, "'first' is required")
        self.stage[name] = self.added(options)
        return {'result': dict(self.stage[name])}

    def stageuser_mod(self, name, **options):
        renamed = 'rename' in options
        result = self.modify(self.stage, name, options)
        if renamed:
            raise FreeIPAError(ERR_EMPTY_RESULT, "no matching entry found")
        return result

    def user_mod(self, name, **options):
        return self.modify(self.users, name, options)

    def stageuser_del(self, name):
        del self.stage[name]
        return {'result': {'failed': []}}

    def stageuser_activate(self, name):
        entry = self.stage.pop(name)
        self.next_id += 1
        entry.setdefault('uidnumber', self.next_id)
        self.users[name] = entry | {'nsaccountlock': False, 'preserved': False}
        return {'result': entry}

    def user_disable(self, name):
        if self.users[name]['nsaccountlock']:
            raise FreeIPAError(ERR_ALREADY_INACTIVE, "already disabled")
        self.users[name]['nsaccountlock'] = True
        return {'result': True}

    def user_enable(self, name):
        if not self.users[name]['nsaccountlock']:
            raise FreeIPAError(ERR_ALREADY_ACTIVE, "already enabled")
        self.users[name]['nsaccountlock'] = False
        return {'result': True}

    def user_del(self, name, preserve=False):
        assert preserve, "SCIM must never hard delete an active user"
        self.users[name]['preserved'] = True
        for group in self.groups.values():
            if name in group['member_user']:
                group['member_user'].remove(name)
        return {'result': {'failed': []}}

    def user_stage(self, name):
        entry = self.users[name]
        assert entry['preserved']
        # All attributes are copied, but not the SCIM object class
        self.refuse_fields(set(), [(a, entry.get(a)) for a in SCIM_FIELDS])
        self.users.pop(name)
        self.stage[name] = {
            k: v for k, v in entry.items()
            if k not in ('preserved', 'nsaccountlock')
        } | {'objectclass': [
            c for c in entry.get('objectclass', []) if c != SCIM_CLASS
        ]}
        return {'result': {'failed': []}}

    def group_show(self, name, **_):
        if name not in self.groups:
            self.not_found(name)
        return {'result': json.loads(json.dumps(self.groups[name]))}

    def new_id(self, wanted=None):
        """FreeIPA's own pool, unless a number is given (DNA magic -1)."""
        if wanted is None:
            self.next_id += 1
            return self.next_id
        return wanted

    def group_add(self, name, description=None, nonposix=False,
                  gidnumber=None, **options):
        if name in self.groups:
            raise FreeIPAError(ERR_DUPLICATE, "group exists")
        self.groups[name] = self.added(options) | {
            'cn': [name], 'description': description, 'member_user': []
        }
        if not nonposix:
            self.groups[name]['gidnumber'] = [self.new_id(gidnumber)]
        return {'result': json.loads(json.dumps(self.groups[name]))}

    def group_del(self, name):
        del self.groups[name]
        return {'result': {'failed': []}}

    def group_mod(self, name, posix=False, gidnumber=None, delattr=None,
                  **options):
        if posix:
            self.groups[name]['gidnumber'] = [self.new_id(gidnumber)]
            return {'result': {}}
        if delattr:
            # One LDAP modify: delete this exact value, add the new one
            attr, old = delattr.split('=', 1)
            if self.groups[name].get(attr) != old:
                raise FreeIPAError(
                    ERR_ATTR_VALUE_NOT_FOUND, f"{attr} does not contain {old}"
                )
            new = options['addattr']
            new = new[0] if isinstance(new, list) else new
            self.groups[name][attr] = new.split('=', 1)[1]
            return {'result': {}}
        return self.modify(self.groups, name, options)

    @staticmethod
    def found(entries, filters):
        result = [
            dict(entry) for entry in entries
            if all(value in numbers(entry, key)
                   for key, value in filters.items())
        ]
        return {'result': result, 'count': len(result)}

    def user_find(self, preserved=False, sizelimit=None, **filters):
        return self.found([
            entry for entry in self.users.values()
            if bool(entry.get('preserved')) == preserved
        ], filters)

    def stageuser_find(self, sizelimit=None, **filters):
        return self.found(self.stage.values(), filters)

    def group_find(self, sizelimit=None, **filters):
        return self.found(self.groups.values(), filters)

    def group_add_member(self, name, user=()):
        failed = []
        for uid in user:
            active = uid in self.users and not self.users[uid].get('preserved')
            if active:
                self.groups[name]['member_user'].append(uid)
            else:
                failed.append([uid, 'no such entry'])
        return {
            'result': {}, 'completed': len(user) - len(failed),
            'failed': {'member': {'user': failed, 'group': []}}
        }

    def group_remove_member(self, name, user=()):
        for uid in user:
            self.groups[name]['member_user'].remove(uid)
        return {'result': {}, 'completed': len(user)}

    def ldap_search(self, container, key, id=None):
        """What FreeIPADirectory.search finds: preserved users are not."""
        entries = {
            'stage': self.stage,
            'active': {
                n: e for n, e in self.users.items() if not e.get('preserved')
            },
            'group': self.groups
        }[container]
        return [
            (name, entry[ID_ATTRIBUTE],
             json.loads(entry[DOCUMENT_ATTRIBUTE])
             if entry.get(DOCUMENT_ATTRIBUTE) else None)
            for name, entry in entries.items()
            if entry.get(ID_ATTRIBUTE) and id in (None, entry[ID_ATTRIBUTE])
        ]


class FakeDirectory(object):
    """FreeIPADirectory on top of FakeIPA; goes through call() as well."""

    def __init__(self, ipa):
        self.ipa = ipa

    def search(self, container, key, id=None):
        return self.ipa.call('ldap_search', container, key, id)


@pytest.fixture
def ipa():
    return FakeIPA()


@pytest.fixture
def directory(ipa):
    return FakeDirectory(ipa)


@pytest.fixture
def users(ipa, directory):
    return FreeIPAUserPlugin('Users', ipa, directory)


@pytest.fixture
def groups(ipa, directory, users):
    return FreeIPAGroupPlugin('Groups', ipa, directory, users)


@pytest.fixture
def scim(test_app, users, groups, monkeypatch):
    """The real HTTP API with FreeIPA as backend."""
    monkeypatch.setattr('data.users.Users', users)
    monkeypatch.setattr('data.groups.Groups', groups)
    return test_app


def user_doc(id='u1', userName='alice', **extra):
    return json.dumps({'id': id, 'userName': userName, 'active': True} | extra)


def group_doc(id='g1', displayName='Team', members=(), **extra):
    return json.dumps({
        'id': id, 'displayName': displayName,
        'members': [{'value': member} for member in members]
    } | extra)


# Mapping

def test_valid_ssh_key():
    assert valid_ssh_key(ssh_key())
    assert not valid_ssh_key('ssh-ed25519 abc')
    assert not valid_ssh_key('garbage')
    assert not valid_ssh_key('ssh-ed25519 !!!')
    assert not valid_ssh_key(f"ssh-rsa {ssh_key().split()[1]}")


def test_ssh_keys_merges_sources_and_drops_invalid():
    resource = {
        'userName': 'alice',
        SRAM_USER_EXTENSION: {'sshPublicKey': [ssh_key(), 'garbage']},
        'x509Certificates': [{'value': ssh_key()}, {'value': 'MIICert'}]
    }
    assert ssh_keys(resource) == [ssh_key()]


def test_ssh_keys_accepts_single_string():
    resource = {SRAM_USER_EXTENSION: {'sshPublicKey': ssh_key()}}
    assert ssh_keys(resource) == [ssh_key()]


def test_user_attributes_fall_back_for_required_names():
    assert user_attributes({'userName': 'alice'})['sn'] == 'alice'

    attributes = user_attributes({'userName': 'a', 'displayName': 'Al Ice B'})
    assert (attributes['givenname'], attributes['sn']) == ('Al', 'B')
    assert attributes['cn'] == 'Al Ice B'


def test_user_attributes_prefer_scim_name():
    attributes = user_attributes({
        'userName': 'alice',
        'name': {'givenName': 'Alice', 'familyName': 'Jones'},
        'emails': [{'value': 'a@example.org'}]
    })
    assert attributes['cn'] == 'Alice Jones'
    assert attributes['mail'] == ['a@example.org']


# Users

def test_new_user_is_staged_with_marker(users, ipa):
    users['u1'] = user_doc()

    assert 'alice' in ipa.stage
    assert ipa.stage['alice']['userclass'] == ['scim']
    assert not ipa.users
    assert users.ipa_name('u1') == 'alice'


def test_scim_document_is_kept_in_freeipa(users, ipa):
    users['u1'] = user_doc(displayName='Alice Jones')

    entry = ipa.stage['alice']
    assert SCIM_CLASS in entry['objectclass']
    assert entry[ID_ATTRIBUTE] == 'u1'
    assert json.loads(entry[DOCUMENT_ATTRIBUTE])['displayName'] == 'Alice Jones'
    assert users['u1']['displayName'] == 'Alice Jones'
    assert list(users) == ['u1']


def test_failed_scim_data_write_removes_the_stage_user(users, ipa):
    def refused(name, **options):
        raise FreeIPAError(2100, "insufficient access")

    ipa.stageuser_mod = refused

    with pytest.raises(FreeIPAError):
        users['u1'] = user_doc()

    assert 'alice' not in ipa.stage


def test_failed_cleanup_is_logged(users, ipa, caplog):
    def refused(name, **options):
        raise FreeIPAError(2100, "insufficient access")

    ipa.stageuser_mod = refused
    ipa.stageuser_del = refused

    with pytest.raises(FreeIPAError):
        users['u1'] = user_doc()

    assert 'Could not remove stage user alice' in caplog.text


def test_username_is_lowercased(users, ipa):
    users['u1'] = user_doc(userName='Alice')
    assert 'alice' in ipa.stage


def test_failed_write_stores_nothing(users, ipa):
    ipa.stageuser_add = None

    with pytest.raises(TypeError):
        users['u1'] = user_doc()

    assert users['u1'] is None


def test_refuses_to_take_over_unmanaged_user(users, ipa):
    ipa.users['admin'] = {'nsaccountlock': False}

    with pytest.raises(BackendError) as e:
        users['u1'] = user_doc(userName='admin')

    assert e.value.status_code == 409
    assert 'user_mod' not in ipa.calls


def test_refuses_two_resources_on_one_name(users):
    users['u1'] = user_doc(userName='alice')

    with pytest.raises(BackendError) as e:
        users['u2'] = user_doc(id='u2', userName='ALICE')

    assert e.value.status_code == 409


def test_update_while_staged_and_after_activation(users, ipa):
    users['u1'] = user_doc()
    users['u1'] = user_doc(displayName='Alice Jones')
    assert ipa.stage['alice']['sn'] == 'Jones'

    ipa.stageuser_activate('alice')
    users['u1'] = user_doc(displayName='Alice Smith')
    assert ipa.users['alice']['sn'] == 'Smith'


def test_unchanged_write_is_not_an_error(users):
    users['u1'] = user_doc()
    users['u1'] = user_doc()


def test_rename(users, ipa):
    users['u1'] = user_doc()
    ipa.stageuser_activate('alice')

    users['u1'] = user_doc(userName='alicia')

    assert 'alicia' in ipa.users
    assert users.ipa_name('u1') == 'alicia'


def test_rename_stage_user_despite_freeipa_error(users, ipa):
    users['u1'] = user_doc()

    users['u1'] = user_doc(userName='alicia', displayName='Alicia Jones')

    assert list(ipa.stage) == ['alicia']
    assert ipa.stage['alicia']['sn'] == 'Jones'
    assert users['u1']['userName'] == 'alicia'


def test_rename_stage_user_real_error_is_raised(users, ipa, monkeypatch):
    users['u1'] = user_doc()
    real = ipa.stageuser_mod

    def lost(name, **options):
        if 'rename' in options:
            ipa.not_found(name)
        return real(name, **options)

    monkeypatch.setattr(ipa, 'stageuser_mod', lost)

    with pytest.raises(FreeIPAError):
        users['u1'] = user_doc(userName='alicia')


def test_rename_stage_user_that_did_not_happen_is_raised(users, ipa,
                                                         monkeypatch):
    users['u1'] = user_doc()
    real = ipa.stageuser_mod

    def nothing(name, **options):
        if 'rename' in options:
            raise FreeIPAError(ERR_EMPTY_RESULT, "no matching entry found")
        return real(name, **options)

    monkeypatch.setattr(ipa, 'stageuser_mod', nothing)

    with pytest.raises(FreeIPAError):
        users['u1'] = user_doc(userName='alicia')
    assert 'alice' in ipa.stage


def test_rename_onto_existing_user_is_refused(users, ipa):
    users['u1'] = user_doc()
    users['u2'] = user_doc(id='u2', userName='bob')

    with pytest.raises(BackendError) as e:
        users['u1'] = user_doc(userName='bob')

    assert e.value.status_code == 409


def test_deactivate_and_reactivate(users, ipa):
    users['u1'] = user_doc()
    ipa.stageuser_activate('alice')

    users['u1'] = user_doc().replace('true', 'false')
    assert ipa.users['alice']['nsaccountlock'] is True

    users['u1'] = user_doc()
    assert ipa.users['alice']['nsaccountlock'] is False


def test_unrelated_update_keeps_manual_disable(users, ipa):
    users['u1'] = user_doc()
    ipa.stageuser_activate('alice')
    ipa.user_disable('alice')

    users['u1'] = user_doc(displayName='Alice Jones')

    assert ipa.users['alice']['nsaccountlock'] is True


def test_delete_preserves_active_user(users, ipa):
    users['u1'] = user_doc()
    ipa.stageuser_activate('alice')

    del users['u1']

    assert ipa.users['alice']['preserved'] is True
    assert ID_ATTRIBUTE not in ipa.users['alice']
    assert users['u1'] is None
    assert list(users) == []


def test_delete_survives_failing_cleanup(users, ipa, monkeypatch, caplog):
    users['u1'] = user_doc()
    ipa.stageuser_activate('alice')

    def refused(name, **options):
        raise FreeIPAError(2100, "insufficient access")

    monkeypatch.setattr(ipa, 'user_mod', refused)

    del users['u1']

    assert ipa.users['alice']['preserved'] is True
    assert users['u1'] is None
    assert 'Could not clear SCIM data of alice' in caplog.text


def test_delete_unknown_user_is_ignored(users, ipa):
    del users['nope']

    assert 'user_del' not in ipa.calls


def test_delete_removes_stage_user(users, ipa):
    users['u1'] = user_doc()

    del users['u1']

    assert 'alice' not in ipa.stage


def test_returning_user_needs_approval_and_keeps_uid(users, ipa):
    users['u1'] = user_doc()
    ipa.stageuser_activate('alice')
    uid = ipa.users['alice']['uidnumber']
    del users['u1']

    users['u2'] = user_doc(id='u2')

    assert 'alice' not in ipa.users
    assert ipa.stage['alice'][ID_ATTRIBUTE] == 'u2'
    ipa.stageuser_activate('alice')
    assert ipa.users['alice']['uidnumber'] == uid


def test_user_preserved_by_hand_returns_through_staging(users, ipa):
    users['u1'] = user_doc()
    ipa.stageuser_activate('alice')
    ipa.user_del('alice', preserve=True)   # keeps the SCIM fields

    assert users['u1'] is None

    users['u1'] = user_doc()

    assert ipa.stage['alice'][ID_ATTRIBUTE] == 'u1'


def test_marked_user_without_scim_data_is_adopted(users, ipa):
    users['u1'] = user_doc()
    ipa.stageuser_activate('alice')
    for field in SCIM_FIELDS:
        ipa.users['alice'].pop(field)

    users['u2'] = user_doc(id='u2', displayName='Alice Jones')

    assert ipa.users['alice']['sn'] == 'Jones'
    assert ipa.users['alice'][ID_ATTRIBUTE] == 'u2'


def test_rejected_stage_user_is_gone_and_staged_again(users, ipa):
    users['u1'] = user_doc()
    ipa.stageuser_del('alice')   # an administrator rejects it

    assert users['u1'] is None

    users['u1'] = user_doc(displayName='Alice Jones')   # SRAM creates again

    assert ipa.stage['alice']['sn'] == 'Jones'


def test_update_of_user_gone_meanwhile_stages_it_again(users, ipa, monkeypatch):
    users['u1'] = user_doc()
    stale = users.find('u1')
    ipa.stageuser_del('alice')
    monkeypatch.setattr(users, 'find', lambda id: stale)

    users['u1'] = user_doc(displayName='Alice Jones')

    assert ipa.stage['alice']['sn'] == 'Jones'


def test_reconcile_does_not_undo_a_reactivation(users, ipa, monkeypatch):
    users['u1'] = user_doc().replace('true', 'false')
    ipa.stageuser_activate('alice')
    stale = ipa.ldap_search('active', 'uid')
    users['u1'] = user_doc()   # SCIM reactivates after the reconciler read

    real = ipa.ldap_search
    monkeypatch.setattr(ipa, 'ldap_search',
                        lambda c, k, id=None: stale if id is None else real(c, k, id))
    users.reconcile()

    assert ipa.users['alice']['nsaccountlock'] is False


def test_reconcile_skips_user_removed_meanwhile(users, ipa, monkeypatch):
    users['u1'] = user_doc().replace('true', 'false')
    ipa.stageuser_activate('alice')
    stale = ipa.ldap_search('active', 'uid')
    del users['u1']

    real = ipa.ldap_search
    monkeypatch.setattr(ipa, 'ldap_search',
                        lambda c, k, id=None: stale if id is None else real(c, k, id))
    users.reconcile()

    assert 'user_disable' not in ipa.calls


def test_reconcile_applies_deactivation_after_activation(users, ipa):
    users['u1'] = user_doc().replace('true', 'false')
    users['u2'] = user_doc(id='u2', userName='bob')
    ipa.stageuser_activate('alice')
    ipa.stageuser_activate('bob')

    users.reconcile()

    assert ipa.users['alice']['nsaccountlock'] is True
    assert ipa.users['bob']['nsaccountlock'] is False


# Groups

def test_group_is_posix_and_prefixed(groups, ipa):
    groups['g1'] = group_doc(displayName='My Team')

    assert ipa.groups['sram-my-team']['gidnumber']
    assert ipa.groups['sram-my-team']['description'] == 'My Team'
    assert ipa.groups['sram-my-team'][ID_ATTRIBUTE] == 'g1'
    assert groups['g1']['displayName'] == 'My Team'
    assert list(groups) == ['g1']


def test_failed_members_leave_a_new_group_without_scim_data(
        users, groups, ipa, monkeypatch):
    users['u1'] = user_doc()
    ipa.stageuser_activate('alice')

    def timeout(name, **options):
        raise BackendError(503, "FreeIPA unreachable")

    monkeypatch.setattr(ipa, 'group_add_member', timeout)
    with pytest.raises(BackendError):
        groups['g1'] = group_doc(members=['u1'])

    # The group exists, but is not a SCIM resource yet
    assert ID_ATTRIBUTE not in ipa.groups['sram-team']
    assert groups['g1'] is None

    # SRAM tries again: the group is adopted, not refused
    monkeypatch.undo()
    groups['g1'] = group_doc(members=['u1'])
    assert ipa.groups['sram-team'][ID_ATTRIBUTE] == 'g1'
    assert ipa.groups['sram-team']['member_user'] == ['alice']


def test_failed_members_keep_the_old_document(users, groups, ipa, monkeypatch):
    users['u1'] = user_doc()
    ipa.stageuser_activate('alice')
    groups['g1'] = group_doc(displayName='Team')

    def timeout(name, **options):
        raise BackendError(503, "FreeIPA unreachable")

    monkeypatch.setattr(ipa, 'group_add_member', timeout)
    with pytest.raises(BackendError):
        groups['g1'] = group_doc(displayName='Team', members=['u1'])

    assert groups['g1']['members'] == []


def test_members_are_changed_in_chunks(users, groups, ipa):
    groups.CHUNK = 2
    for i in range(5):
        users[f"u{i}"] = user_doc(id=f"u{i}", userName=f"user{i}")
        ipa.stageuser_activate(f"user{i}")

    groups['g1'] = group_doc(members=[f"u{i}" for i in range(5)])
    assert ipa.calls.count('group_add_member') == 3
    assert len(ipa.groups['sram-team']['member_user']) == 5

    groups['g1'] = group_doc(members=['u0'])
    assert ipa.calls.count('group_remove_member') == 2
    assert ipa.groups['sram-team']['member_user'] == ['user0']


def test_members_are_looked_up_in_one_search(users, groups, ipa):
    for i in range(20):
        users[f"u{i}"] = user_doc(id=f"u{i}", userName=f"user{i}")
    ipa.calls.clear()

    groups['g1'] = group_doc(members=[f"u{i}" for i in range(20)])

    # One search per user container, plus finding the group itself
    assert ipa.calls.count('ldap_search') <= 4


def test_group_name_prefers_urn(groups, ipa):
    groups['g1'] = group_doc(**{
        SRAM_GROUP_EXTENSION: {'urn': 'surf_demo:test30', 'description': 'd'}
    })

    assert ipa.groups['sram-surf_demo-test30']['description'] == 'd'


def test_group_cannot_reach_ipa_builtin(groups, ipa):
    ipa.groups['admins'] = {'gidnumber': [1], 'member_user': ['admin']}

    groups['g1'] = group_doc(displayName='admins')

    assert ipa.groups['admins']['member_user'] == ['admin']
    assert 'sram-admins' in ipa.groups


def test_group_requires_prefix(ipa, directory, users):
    with pytest.raises(Exception):
        FreeIPAGroupPlugin('Groups', ipa, directory, users, prefix='')


def test_group_name_collision_is_refused(groups):
    groups['g1'] = group_doc(displayName='a:b')

    with pytest.raises(BackendError) as e:
        groups['g2'] = group_doc(id='g2', displayName='a b')

    assert e.value.status_code == 409


def test_unusable_group_name_is_refused(groups):
    with pytest.raises(BackendError) as e:
        groups['g1'] = group_doc(displayName=':::')

    assert e.value.status_code == 400


def test_group_name_survives_display_name_change(groups, ipa):
    groups['g1'] = group_doc(displayName='Team')
    groups['g1'] = group_doc(displayName='Renamed')

    assert list(ipa.groups) == ['sram-team']
    assert ipa.groups['sram-team']['description'] == 'Renamed'


def test_existing_non_posix_group_is_converted(groups, ipa):
    ipa.groups['sram-team'] = {'description': 'x', 'member_user': []}

    groups['g1'] = group_doc()

    assert ipa.groups['sram-team']['gidnumber']


def test_group_deleted_by_hand_is_recreated(groups, ipa):
    groups['g1'] = group_doc()
    del ipa.groups['sram-team']

    groups['g1'] = group_doc()

    assert 'sram-team' in ipa.groups


def test_staged_member_joins_after_activation(users, groups, ipa):
    users['u1'] = user_doc()
    groups['g1'] = group_doc(members=['u1'])
    assert ipa.groups['sram-team']['member_user'] == []

    ipa.stageuser_activate('alice')
    groups.reconcile()

    assert ipa.groups['sram-team']['member_user'] == ['alice']


def test_members_are_added_and_removed(users, groups, ipa):
    for id, name in (('u1', 'alice'), ('u2', 'bob')):
        users[id] = user_doc(id=id, userName=name)
        ipa.stageuser_activate(name)

    groups['g1'] = group_doc(members=['u1'])
    groups['g1'] = group_doc(members=['u2'])

    assert ipa.groups['sram-team']['member_user'] == ['bob']


def test_delete_empties_but_keeps_group(users, groups, ipa):
    users['u1'] = user_doc()
    ipa.stageuser_activate('alice')
    groups['g1'] = group_doc(members=['u1'])
    gid = ipa.groups['sram-team']['gidnumber']

    del groups['g1']

    assert ipa.groups['sram-team']['member_user'] == []
    assert ID_ATTRIBUTE not in ipa.groups['sram-team']
    assert groups['g1'] is None

    groups['g2'] = group_doc(id='g2')
    assert ipa.groups['sram-team']['gidnumber'] == gid
    assert ipa.groups['sram-team'][ID_ATTRIBUTE] == 'g2'


def test_delete_group_already_gone(groups, ipa):
    groups['g1'] = group_doc()
    del ipa.groups['sram-team']

    del groups['g1']

    assert groups['g1'] is None


def test_delete_group_removed_meanwhile(groups, ipa, monkeypatch):
    groups['g1'] = group_doc()
    monkeypatch.setattr(ipa, 'group_show', lambda name, **_: ipa.not_found(name))

    del groups['g1']

    assert 'group_remove_member' not in ipa.calls


def test_reconcile_survives_missing_group(users, groups, ipa):
    users['u1'] = user_doc()
    ipa.stageuser_activate('alice')
    groups['g1'] = group_doc(displayName='gone', members=['u1'])
    groups['g2'] = group_doc(id='g2', displayName='kept', members=['u1'])
    del ipa.groups['sram-gone']
    ipa.groups['sram-kept']['member_user'] = []

    groups.reconcile()

    assert ipa.groups['sram-kept']['member_user'] == ['alice']


def test_group_reconcile_uses_current_members(users, groups, ipa, monkeypatch):
    for id, name in (('u1', 'alice'), ('u2', 'bob')):
        users[id] = user_doc(id=id, userName=name)
        ipa.stageuser_activate(name)
    groups['g1'] = group_doc(members=['u1'])
    stale = ipa.ldap_search('group', 'cn')
    groups['g1'] = group_doc(members=['u2'])   # SCIM changes the members

    real = ipa.ldap_search
    monkeypatch.setattr(ipa, 'ldap_search',
                        lambda c, k, id=None: stale if (c, id) == ('group', None)
                        else real(c, k, id))
    groups.reconcile()

    assert ipa.groups['sram-team']['member_user'] == ['bob']


def test_reconcile_skips_group_removed_meanwhile(users, groups, ipa, monkeypatch):
    users['u1'] = user_doc()
    groups['g1'] = group_doc(members=['u1'])
    monkeypatch.setattr(ipa, 'group_show', lambda name, **_: ipa.not_found(name))

    groups.reconcile()

    assert 'group_add_member' not in ipa.calls[-2:]


def test_reconcile_logs_group_errors(users, groups, ipa, monkeypatch, caplog):
    users['u1'] = user_doc()
    groups['g1'] = group_doc(members=['u1'])

    def denied(*args, **kwargs):
        raise FreeIPAError(2100, "denied")

    monkeypatch.setattr(ipa, 'group_show', denied)

    groups.reconcile()

    assert 'reconcile failed' in caplog.text


def test_reconciler_disabled_with_zero_interval(users, groups):
    assert start_reconciler(users, groups, 0) is None


def test_reconciler_thread_runs(users, groups, ipa, monkeypatch):
    ran = threading.Event()
    monkeypatch.setattr(users, 'reconcile', ran.set)

    thread = start_reconciler(users, groups, 0.01)

    assert thread.daemon
    assert ran.wait(5)


def test_reconciler_survives_errors(users, groups, monkeypatch):
    ran = threading.Event()

    def fail():
        ran.set()
        raise BackendError(503, "down")

    monkeypatch.setattr(users, 'reconcile', fail)

    thread = start_reconciler(users, groups, 0.01)

    assert ran.wait(5)
    ran.clear()
    assert ran.wait(5)
    assert thread.is_alive()


@pytest.mark.parametrize('method', ['user_show', 'stageuser_show'])
def test_lookup_propagates_other_errors(users, ipa, method):
    def denied(*args, **kwargs):
        raise FreeIPAError(2100, "denied")

    if method == 'stageuser_show':
        ipa.user_show = lambda *a, **k: ipa.not_found('x')
    setattr(ipa, method, denied)

    with pytest.raises(FreeIPAError):
        users.lookup('alice')


def test_other_modify_errors_are_raised(users, ipa):
    users['u1'] = user_doc()

    def denied(*args, **kwargs):
        raise FreeIPAError(2100, "denied")

    ipa.stageuser_mod = denied

    with pytest.raises(FreeIPAError):
        users['u1'] = user_doc(displayName='Alice Jones')


def test_set_active_raises_other_errors(users, ipa):
    def denied(*args, **kwargs):
        raise FreeIPAError(2100, "denied")

    ipa.user_disable = denied

    with pytest.raises(FreeIPAError):
        users.set_active('alice', False)


def test_group_errors_are_raised(groups, ipa):
    groups['g1'] = group_doc()

    def denied(*args, **kwargs):
        raise FreeIPAError(2100, "denied")

    ipa.group_show = denied

    with pytest.raises(FreeIPAError):
        groups['g1'] = group_doc()

    with pytest.raises(FreeIPAError):
        del groups['g1']

    assert groups['g1'] is not None


def test_provision_is_abstract(ipa, directory):
    plugin = FreeIPAPlugin('Users', ipa, directory)

    with pytest.raises(NotImplementedError):
        plugin['u1'] = user_doc()


# Through the HTTP API

def test_http_lifecycle(scim, ipa):
    response = scim.post('/Users', headers=HEADERS, json={
        'userName': 'alice',
        'active': True,
        'externalId': 'alice@sram.surf.nl',
        'displayName': 'Alice Jones',
        'emails': [{'primary': True, 'value': 'alice@example.org'}],
        SRAM_USER_EXTENSION: {'sshPublicKey': [ssh_key()]}
    })
    assert response.status_code == 201, response.text
    user = response.json()
    assert ID_ATTRIBUTE not in user
    assert ipa.stage['alice'][ID_ATTRIBUTE] == user['id']
    assert ipa.stage['alice']['ipasshpubkey'] == [ssh_key()]

    found = scim.get(
        '/Users', headers=HEADERS,
        params={'filter': 'externalId eq "alice@sram.surf.nl"'}
    ).json()
    assert found['totalResults'] == 1

    response = scim.post('/Groups', headers=HEADERS, json={
        'displayName': 'Team',
        'members': [{'value': user['id']}]
    })
    assert response.status_code == 201, response.text
    group = response.json()

    ipa.stageuser_activate('alice')

    # SRAM sends the complete group on update
    response = scim.put(f"/Groups/{group['id']}", headers=HEADERS, json={
        'displayName': 'Team',
        'members': [{'value': user['id']}]
    })
    assert response.status_code == 200, response.text
    assert ipa.groups['sram-team']['member_user'] == ['alice']

    response = scim.patch(f"/Users/{user['id']}", headers=HEADERS, json={
        'schemas': ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
        'Operations': [{'op': 'replace', 'path': 'active', 'value': False}]
    })
    assert response.status_code == 200, response.text
    assert ipa.users['alice']['nsaccountlock'] is True

    response = scim.delete(f"/Users/{user['id']}", headers=HEADERS)
    assert response.status_code == 204
    assert ipa.users['alice']['preserved'] is True
    assert ipa.groups['sram-team']['member_user'] == []

    response = scim.delete(f"/Groups/{group['id']}", headers=HEADERS)
    assert response.status_code == 204
    assert 'sram-team' in ipa.groups


# JSON-RPC client

class FakeResponse(object):
    def __init__(self, status_code=200, body=None, headers=None):
        self.status_code = status_code
        self.body = body
        self.headers = headers or {}

    def json(self):
        return self.body


class FakeSession(object):
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []

    def post(self, url, **kwargs):
        self.requests.append((url, kwargs))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def client(*responses):
    result = FreeIPAClient('https://ipa.example.org/', 'scim', 'pw', timeout=1)
    result.session = FakeSession(responses)
    return result


def test_client_defaults():
    plain = FreeIPAClient('https://ipa.example.org/', 'scim', 'pw')
    assert plain.session.verify is True
    assert plain.session.headers['Referer'] == 'https://ipa.example.org/ipa'

    pinned = FreeIPAClient('https://ipa', 'scim', 'pw', ca_cert='/ca.crt')
    assert pinned.session.verify == '/ca.crt'


def test_client_logs_in_on_401_and_retries():
    ok = FakeResponse(body={'result': {'result': {'uid': ['alice']}}})
    c = client(FakeResponse(401), FakeResponse(200), ok)

    result = c.call('user_show', 'alice', all=True)

    assert result['result']['uid'] == ['alice']
    urls = [url for url, _ in c.session.requests]
    assert urls == [
        'https://ipa.example.org/ipa/session/json',
        'https://ipa.example.org/ipa/session/login_password',
        'https://ipa.example.org/ipa/session/json',
    ]
    assert c.session.requests[0][1]['json'] == {
        'method': 'user_show', 'params': [['alice'], {'all': True}], 'id': 0
    }
    assert c.session.requests[1][1]['data'] == {
        'user': 'scim', 'password': 'pw'
    }


def test_client_reports_expired_password():
    c = client(
        FakeResponse(401),
        FakeResponse(401, headers={'X-IPA-Rejection-Reason': 'password-expired'})
    )

    with pytest.raises(BackendError) as e:
        c.call('ping')

    assert e.value.status_code == 503
    assert 'password-expired' in e.value.detail


@pytest.mark.parametrize('code,status', [
    (ERR_VALIDATION, 400), (ERR_DUPLICATE, 409), (2100, 503)
])
def test_client_maps_ipa_errors(code, status):
    c = client(FakeResponse(body={'error': {'code': code, 'message': 'no'}}))

    with pytest.raises(FreeIPAError) as e:
        c.call('user_add')

    assert e.value.status_code == status
    assert e.value.code == code


def test_client_unreachable():
    c = client(requests.ConnectionError('refused by ipa.example.org:443'))

    with pytest.raises(BackendError) as e:
        c.call('ping')

    assert e.value.status_code == 503
    assert 'ipa.example.org' not in e.value.detail


class BrokenResponse(FakeResponse):
    def json(self):
        raise ValueError("Expecting value")


@pytest.mark.parametrize('response', [
    BrokenResponse(200), FakeResponse(200, {'version': 1}), FakeResponse(200, [])
])
def test_client_unreadable_response_is_503(response):
    with pytest.raises(BackendError) as e:
        client(response).call('ping')

    assert e.value.status_code == 503
    assert 'unreadable' in e.value.detail


def test_client_http_error():
    with pytest.raises(BackendError) as e:
        client(FakeResponse(500)).call('ping')

    assert e.value.status_code == 503


# Dedicated ID range

def counter(ipa, group='scim-id-counter'):
    return int(re.search(r'Last ID used: (\d+)',
                         ipa.groups[group]['description']).group(1))


@pytest.fixture
def ids(ipa):
    return IDAllocator(ipa, 1000000, 1000009)


@pytest.fixture
def ranged(ipa, ids, directory):
    users = FreeIPAUserPlugin('Users', ipa, directory, ids=ids)
    groups = FreeIPAGroupPlugin('Groups', ipa, directory, users, ids=ids)
    return users, groups


def test_numbers_accepts_lists_strings_and_garbage():
    assert numbers({'uidnumber': ['5', 6, 'x', None]}, 'uidnumber') == [5, 6]
    assert numbers({'uidnumber': '7'}, 'uidnumber') == [7]
    assert numbers({}, 'uidnumber') == []


def test_invalid_range_is_refused(ipa):
    for low, high in ((0, 10), (10, 5)):
        with pytest.raises(Exception):
            IDAllocator(ipa, low, high)
    with pytest.raises(Exception):
        IDAllocator(ipa, 1, 2, group='')


def test_counter_group_is_created_visible_and_non_posix(ids, ipa):
    assert ids.allocate() == 1000000

    group = ipa.groups['scim-id-counter']
    assert 'gidnumber' not in group
    assert group['description'].startswith('Last ID used: 1000000.')
    assert 'range 1000000-1000009' in group['description']


def test_numbers_go_up_and_are_never_reused(ids, ipa):
    assert [ids.allocate() for _ in range(3)] == [1000000, 1000001, 1000002]

    # Nothing in FreeIPA holds 1000002 any more, it is still not handed out
    assert ids.allocate() == 1000003


def test_counter_starts_above_numbers_already_in_range(ids, ipa):
    ipa.users['old'] = {'uidnumber': ['1000004'], 'preserved': True}
    ipa.groups['other'] = {'gidnumber': ['1973600001'], 'member_user': []}

    assert ids.allocate() == 1000005


def test_number_used_outside_scim_is_skipped(ids, ipa):
    ids.allocate()
    ipa.stage['manual'] = {'uidnumber': 1000001}
    ipa.groups['manual'] = {'gidnumber': ['1000002'], 'member_user': []}

    assert ids.allocate() == 1000003
    assert counter(ipa) == 1000003


def test_lost_race_retries_with_the_new_value(ids, ipa, monkeypatch):
    ids.allocate()
    real = ipa.group_mod
    raced = []

    def other_server_first(name, **options):
        if not raced:
            raced.append(True)
            group = ipa.groups[name]
            group['description'] = ids.label(1000005)
            raise FreeIPAError(ERR_COLLISION, "change collided")
        return real(name, **options)

    monkeypatch.setattr(ipa, 'group_mod', other_server_first)

    assert ids.allocate() == 1000006


def test_stale_value_is_retried(ids, ipa, monkeypatch):
    ids.allocate()
    real = ipa.group_show
    shown = []

    def stale_once(name):
        result = real(name)
        if not shown:
            shown.append(True)
            result['result']['description'] = ids.label(999)
        return result

    monkeypatch.setattr(ipa, 'group_show', stale_once)

    assert ids.allocate() == 1000001


def test_full_range_is_an_error(ids, ipa):
    for _ in range(10):
        ids.allocate()

    with pytest.raises(BackendError) as e:
        ids.allocate()
    assert e.value.status_code == 503
    assert counter(ipa) == 1000009


def test_endless_contention_gives_up(ids, ipa, monkeypatch):
    ids.allocate()

    def always_collides(name, **options):
        raise FreeIPAError(ERR_COLLISION, "change collided")

    monkeypatch.setattr(ipa, 'group_mod', always_collides)

    with pytest.raises(BackendError):
        ids.allocate()


def test_other_counter_errors_are_raised(ids, ipa, monkeypatch):
    ids.allocate()

    def denied(name, **options):
        raise FreeIPAError(2100, "insufficient access")

    monkeypatch.setattr(ipa, 'group_mod', denied)

    with pytest.raises(FreeIPAError):
        ids.allocate()


def test_unreadable_counter_is_an_error(ids, ipa):
    ipa.groups['scim-id-counter'] = {'description': 'edited', 'member_user': []}

    with pytest.raises(BackendError) as e:
        ids.allocate()
    assert e.value.status_code == 503


def test_truncated_find_does_not_start_the_counter(ids, ipa, monkeypatch):
    real = ipa.user_find

    def truncated(**options):
        return real(**options) | {'truncated': True}

    monkeypatch.setattr(ipa, 'user_find', truncated)

    with pytest.raises(BackendError) as e:
        ids.allocate()
    assert e.value.status_code == 503
    assert 'scim-id-counter' not in ipa.groups


def test_counter_below_a_moved_range_starts_at_its_minimum(ipa):
    IDAllocator(ipa, 500, 600).allocate()

    assert IDAllocator(ipa, 1000000, 1000009).allocate() == 1000000


def test_counter_created_by_another_server_meanwhile(ids, ipa, monkeypatch):
    real = ipa.group_add

    def created_elsewhere(name, **options):
        real(name, **options)
        raise FreeIPAError(ERR_DUPLICATE, "group exists")

    monkeypatch.setattr(ipa, 'group_add', created_elsewhere)

    assert ids.allocate() == 1000000


def test_counter_group_must_not_use_the_scim_prefix(ipa, directory, users):
    with pytest.raises(Exception):
        FreeIPAGroupPlugin(
            'Groups', ipa, directory, users,
            ids=IDAllocator(ipa, 1, 10, group='sram-counter')
        )


def test_user_gets_one_number_for_uid_and_gid(ranged, ipa):
    users, _ = ranged
    users['u1'] = user_doc()

    assert ipa.stage['alice']['uidnumber'] == 1000000
    assert ipa.stage['alice']['gidnumber'] == 1000000

    ipa.stageuser_activate('alice')
    assert ipa.users['alice']['uidnumber'] == 1000000


def test_group_gets_a_number_from_the_range(ranged, ipa):
    users, groups = ranged
    users['u1'] = user_doc()
    groups['g1'] = group_doc()

    assert ipa.groups['sram-team']['gidnumber'] == [1000001]


def test_non_posix_group_is_converted_with_a_range_number(ranged, ipa):
    _, groups = ranged
    ipa.groups['sram-team'] = {'description': 'x', 'member_user': []}

    groups['g1'] = group_doc()

    assert ipa.groups['sram-team']['gidnumber'] == [1000000]


def test_updates_do_not_use_numbers(ranged, ipa):
    users, groups = ranged
    users['u1'] = user_doc()
    groups['g1'] = group_doc(members=['u1'])
    users['u1'] = user_doc(displayName='Alice Changed')
    groups['g1'] = group_doc(displayName='Renamed', members=['u1'])

    assert counter(ipa) == 1000001


def test_returning_user_keeps_uid_without_a_new_number(ranged, ipa):
    users, _ = ranged
    users['u1'] = user_doc()
    ipa.stageuser_activate('alice')
    del users['u1']

    users['u2'] = user_doc(id='u2')

    assert ipa.stage['alice']['uidnumber'] == 1000000
    assert counter(ipa) == 1000000


def test_failed_create_uses_up_its_number(ranged, ipa, monkeypatch):
    users, _ = ranged
    real = ipa.stageuser_add

    def rejected(name, **options):
        raise FreeIPAError(ERR_VALIDATION, "invalid")

    monkeypatch.setattr(ipa, 'stageuser_add', rejected)
    with pytest.raises(FreeIPAError):
        users['u1'] = user_doc()

    monkeypatch.setattr(ipa, 'stageuser_add', real)
    users['u2'] = user_doc(id='u2', userName='carol')

    assert ipa.stage['carol']['uidnumber'] == 1000001


def test_without_a_range_freeipa_numbers_as_before(users, groups, ipa):
    users['u1'] = user_doc()
    groups['g1'] = group_doc()

    assert 'uidnumber' not in ipa.stage['alice']
    assert 'scim-id-counter' not in ipa.groups


def test_counter_reads_description_as_freeipa_returns_it(ids, ipa):
    ids.allocate()
    real = ipa.group_show

    def as_list(name):
        result = real(name)
        result['result']['description'] = [result['result']['description']]
        return result

    ipa.group_show = as_list

    assert ids.allocate() == 1000001


def test_counter_without_description_is_an_error(ids, ipa):
    ipa.groups['scim-id-counter'] = {'description': [], 'member_user': []}

    with pytest.raises(BackendError):
        ids.allocate()


@pytest.mark.parametrize('method', ['group_show', 'group_add'])
def test_counter_lookup_errors_are_raised(ids, ipa, monkeypatch, method):
    def denied(*args, **kwargs):
        raise FreeIPAError(2100, "insufficient access")

    if method == 'group_add':
        monkeypatch.setattr(ipa, 'group_show', lambda name: ipa.not_found(name))
    monkeypatch.setattr(ipa, method, denied)

    with pytest.raises(FreeIPAError) as e:
        ids.allocate()
    assert e.value.code == 2100


def test_reconcile_skips_active_users_and_empty_groups(users, groups, ipa):
    users['u1'] = user_doc()
    groups['g1'] = group_doc()
    ipa.calls.clear()

    users.reconcile()
    groups.reconcile()

    assert set(ipa.calls) == {'ldap_search'}


# LDAP lookups

class FakeConnection(object):
    """Stands in for ldap3.Connection."""

    made = []
    fail = 0
    response = []
    code = 0
    unbound = 0
    fail_unbind = False

    def __init__(self, server, user=None, password=None, **options):
        self.user = user
        self.password = password
        self.searches = []
        FakeConnection.made.append(self)

    def unbind(self):
        FakeConnection.unbound += 1
        if FakeConnection.fail_unbind:
            raise LDAPSocketOpenError("already closed")

    def search(self, base, filter, scope, attributes=()):
        if FakeConnection.fail:
            FakeConnection.fail -= 1
            raise LDAPSocketOpenError("connection lost")
        self.searches.append((base, filter, list(attributes)))
        self.response = FakeConnection.response
        self.result = {'result': FakeConnection.code, 'description': 'x'}


@pytest.fixture
def ldap(monkeypatch):
    FakeConnection.made = []
    FakeConnection.fail = 0
    FakeConnection.response = []
    FakeConnection.code = 0
    FakeConnection.unbound = 0
    FakeConnection.fail_unbind = False
    monkeypatch.setattr('data.plugins.freeipa.Connection', FakeConnection)

    directory = FreeIPADirectory(
        'https://ipa.example.org', 'scim', 'secret', '/etc/ipa/ca.crt'
    )
    directory.server = SimpleNamespace(info=SimpleNamespace(
        other={'defaultNamingContext': ['dc=example,dc=org']}
    ))
    return directory


def ldap_entry(name, id, document):
    return {'type': 'searchResEntry', 'dn': f"uid={name},x", 'attributes': {
        'uid': [name], ID_ATTRIBUTE: [id] if id else [],
        DOCUMENT_ATTRIBUTE: [document] if document else []
    }}


def test_ldap_url_follows_freeipa_url():
    directory = FreeIPADirectory('https://ipa.example.org/ipa', 'scim', 'x')
    assert directory.url == 'ldaps://ipa.example.org'
    assert (directory.server.host, directory.server.port) == (
        'ipa.example.org', 636
    )
    assert directory.server.ssl


def test_ldap_url_can_be_set():
    directory = FreeIPADirectory(
        'https://ipa.example.org', 'scim', 'x', ldap_url='ldap://other:1389'
    )
    assert (directory.server.host, directory.server.port) == ('other', 1389)
    assert not directory.server.ssl


def test_ldap_binds_as_service_account_below_the_suffix(ldap):
    ldap.search('active', 'uid')
    ldap.search('active', 'uid')

    anonymous, bound = FakeConnection.made
    assert anonymous.user is None
    assert bound.user == 'uid=scim,cn=users,cn=accounts,dc=example,dc=org'
    assert bound.password == 'secret'
    assert len(bound.searches) == 2


def test_ldap_search_reads_scim_data(ldap):
    FakeConnection.response = [
        ldap_entry('alice', 'u1', '{"userName": "alice"}'),
        ldap_entry('bob', 'u2', None),
        ldap_entry('carol', 'u3', 'not json'),
        {'type': 'searchResRef', 'uri': ['ldap://elsewhere']}
    ]

    found = ldap.search('stage', 'uid')

    assert found == [
        ('alice', 'u1', {'userName': 'alice'}),
        ('bob', 'u2', None),
        ('carol', 'u3', None)
    ]
    base, filter, attributes = FakeConnection.made[-1].searches[0]
    assert base == 'cn=staged users,cn=accounts,cn=provisioning,dc=example,dc=org'
    assert filter == f"({ID_ATTRIBUTE}=*)"
    assert attributes == ['uid', ID_ATTRIBUTE, DOCUMENT_ATTRIBUTE]


def test_ldap_search_escapes_the_id(ldap):
    ldap.search('group', 'cn', 'a*b)(c')

    base, filter, _ = FakeConnection.made[-1].searches[0]
    assert base == 'cn=groups,cn=accounts,dc=example,dc=org'
    assert filter == f"({ID_ATTRIBUTE}=a\\2ab\\29\\28c)"


def test_ldap_reconnects_once(ldap):
    ldap.search('active', 'uid')
    FakeConnection.fail = 1

    assert ldap.search('active', 'uid') == []
    assert len(FakeConnection.made) == 3
    assert FakeConnection.unbound == 2   # rootDSE, then the broken session


def test_ldap_reconnect_survives_failing_unbind(ldap):
    ldap.search('active', 'uid')
    FakeConnection.fail = 1
    FakeConnection.fail_unbind = True

    assert ldap.search('active', 'uid') == []


@pytest.mark.parametrize('code', [4, 50, 32])
def test_ldap_failed_search_is_not_an_empty_result(ldap, code):
    FakeConnection.response = [ldap_entry('alice', 'u1', '{}')]
    FakeConnection.code = code

    with pytest.raises(BackendError) as e:
        ldap.search('active', 'uid', 'u1')

    assert e.value.status_code == 503
    assert f"result {code}" in e.value.detail


def test_ldap_outage_is_503(ldap):
    FakeConnection.fail = 2

    with pytest.raises(BackendError) as e:
        ldap.search('active', 'uid')
    assert e.value.status_code == 503
    assert 'connection lost' not in e.value.detail


def test_first():
    assert first(['a', 'b']) == 'a'
    assert first([]) is None
    assert first('a') == 'a'


# Listings: documents from one search

def three_users(users, ipa):
    for i in range(3):
        users[f"u{i}"] = user_doc(id=f"u{i}", userName=f"user{i}")
    ipa.stageuser_activate('user1')
    ipa.calls.clear()


def test_listing_reads_documents_from_one_search(users, ipa):
    three_users(users, ipa)

    found = [users[id]['userName'] for id in users]

    assert sorted(found) == ['user0', 'user1', 'user2']
    assert ipa.calls.count('ldap_search') == 2   # stage and active


def test_after_the_listing_reads_search_again(users, ipa):
    three_users(users, ipa)
    list(users)
    ipa.calls.clear()

    users['u0']

    assert ipa.calls.count('ldap_search') >= 1


def test_write_during_a_listing_is_seen(users, ipa):
    three_users(users, ipa)
    listing = iter(users)
    next(listing)

    users['u2'] = user_doc(id='u2', userName='user2', displayName='Changed')

    assert users['u2']['displayName'] == 'Changed'


def test_old_snapshot_is_not_used(users, ipa, monkeypatch):
    three_users(users, ipa)
    listing = iter(users)
    next(listing)   # abandoned halfway
    ipa.stage['user0'][DOCUMENT_ATTRIBUTE] = json.dumps(
        {'userName': 'user0', 'displayName': 'Changed elsewhere'}
    )
    later = time.monotonic() + users.SNAPSHOT_SECONDS + 1
    monkeypatch.setattr(time, 'monotonic', lambda: later)

    assert users['u0']['displayName'] == 'Changed elsewhere'


def test_snapshot_is_per_thread(users, ipa):
    three_users(users, ipa)
    listing = iter(users)
    next(listing)
    ipa.stage['user0'][DOCUMENT_ATTRIBUTE] = json.dumps(
        {'userName': 'user0', 'displayName': 'Changed elsewhere'}
    )
    seen = []

    thread = threading.Thread(target=lambda: seen.append(users['u0']))
    thread.start()
    thread.join()

    assert seen[0]['displayName'] == 'Changed elsewhere'
    assert 'displayName' not in users['u0']   # this thread: the snapshot


def test_users_and_groups_have_their_own_snapshot(users, groups, ipa):
    three_users(users, ipa)
    groups['g1'] = group_doc()
    listing = iter(users)
    next(listing)

    assert groups['g1']['displayName'] == 'Team'
    assert groups['u0'] is None


def test_reconcile_drops_snapshots(users, groups, ipa):
    three_users(users, ipa)
    groups['g1'] = group_doc(members=['u0'])
    listing = iter(users)
    next(listing)

    groups.reconcile()

    assert users.snapshot() is None
