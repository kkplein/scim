"""FreeIPA backend: provisions SCIM Users and Groups to FreeIPA.

Overview:

- Users become stage users, which an administrator activates. A SCIM
  delete preserves an active user (its UID stays reserved) and removes a
  stage user. Groups become POSIX groups with a mandatory name prefix.
- Like the other backends, the complete SCIM document is kept in the
  target: on the FreeIPA entry, in two attributes of a standard auxiliary
  object class (see SCIM_CLASS). There is no local database.
- Writes use the FreeIPA JSON-RPC API (FreeIPAClient), so FreeIPA applies
  its own rules and plugins. Lookups by SCIM id use LDAP (FreeIPADirectory),
  because the JSON-RPC API cannot search on these attributes.
- Stage users cannot be group members, and FreeIPA does not report an
  activation. So the plugin starts a background thread of its own
  (start_reconciler, from data/__init__.py) that applies pending
  memberships and deactivations every FREEIPA_RECONCILE_INTERVAL seconds.
  0 turns it off. Each worker process runs one: use a single worker.
- Optionally, UIDs and GIDs come from a dedicated range (IDAllocator).

FreeIPA errors are raised as HTTPException with a fitting status, so a
SCIM client can tell an outage (503) or a conflict (409) from a missing
resource.
"""

import base64
import json
import logging
import re
import ssl
import struct
import threading
import time

from typing import Any, Dict, List, Optional, Set, Tuple

import requests

from urllib.parse import urlparse

from fastapi import HTTPException

from ldap3 import DSA, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

from data.plugins import Plugin

logger = logging.getLogger(__name__)

# Error codes of the FreeIPA JSON-RPC API, see ipalib/errors.py
ERR_REQUIREMENT = 3007
ERR_CONVERSION = 3008
ERR_VALIDATION = 3009
ERR_NOT_FOUND = 4001
ERR_DUPLICATE = 4002
ERR_ALREADY_ACTIVE = 4009
ERR_ALREADY_INACTIVE = 4010
ERR_EMPTY_RESULT = 4031
ERR_ATTR_VALUE_NOT_FOUND = 4026
# "change collided with another change": two LDAP writes at the same moment
ERR_COLLISION = 4201
ERR_EMPTY_MODLIST = 4202

SRAM_USER_EXTENSION = "urn:mace:surf.nl:sram:scim:extension:User"
SRAM_GROUP_EXTENSION = "urn:mace:surf.nl:sram:scim:extension:Group"

# Where the SCIM data lives in FreeIPA: an auxiliary object class of the
# standard Mozilla address book schema, shipped with every FreeIPA server
SCIM_CLASS = "mozillaabpersonalpha"
ID_ATTRIBUTE = "mozillacustom1"
DOCUMENT_ATTRIBUTE = "mozillacustom2"

SSH_KEY = re.compile(r"^(\S+)\s+([A-Za-z0-9+/]+={0,2})(\s.*)?$")

ID_COUNTER = re.compile(r"\bLast ID used: (\d+)\b")


class BackendError(HTTPException):
    """A FreeIPA failure that must reach the SCIM client with its own status.

    Without the error passthrough in the routers and services, the SCIM
    server reports these as 404, like any other backend exception.
    """


class FreeIPAError(BackendError):
    """Error returned by the FreeIPA JSON-RPC API.

    Invalid input becomes 400 and a duplicate 409. Everything else is 503:
    the request may succeed later, and must not look like a missing resource.
    """

    def __init__(self, code: int, message: str):
        if code in (ERR_REQUIREMENT, ERR_CONVERSION, ERR_VALIDATION):
            status_code = 400
        elif code == ERR_DUPLICATE:
            status_code = 409
        else:
            status_code = 503

        super().__init__(status_code, f"FreeIPA: {message}")
        self.code = code


class FreeIPAClient(object):
    """Minimal FreeIPA JSON-RPC client using a password based session."""

    def __init__(
        self,
        url: str,
        username: str,
        password: str,
        ca_cert: Optional[str] = None,
        timeout: int = 30
    ):
        self.url = url.rstrip('/')
        self.username = username
        self.password = password
        self.timeout = timeout
        self.lock = threading.Lock()

        self.session = requests.Session()
        self.session.verify = ca_cert or True
        self.session.headers.update({
            'Referer': f"{self.url}/ipa",
            'Accept': 'application/json'
        })

    def login(self) -> None:
        logger.debug(f"[login]: {self.username} at {self.url}")

        response = self.session.post(
            f"{self.url}/ipa/session/login_password",
            data={'user': self.username, 'password': self.password},
            headers={'Accept': 'text/plain'},
            timeout=self.timeout
        )

        if response.status_code != 200:
            reason = response.headers.get(
                'X-IPA-Rejection-Reason', response.status_code
            )
            raise BackendError(503, f"FreeIPA login failed: {reason}")

    def post(self, method: str, args: tuple, options: dict) -> Any:
        return self.session.post(
            f"{self.url}/ipa/session/json",
            json={'method': method, 'params': [list(args), options], 'id': 0},
            timeout=self.timeout
        )

    def call(self, method: str, *args, **options) -> Dict[str, Any]:
        """Calls one API command and returns its result, or raises."""
        logger.debug(f"[call]: {method} {args} {list(options)}")

        with self.lock:
            try:
                response = self.post(method, args, options)

                # No session yet, or the session expired
                if response.status_code == 401:
                    self.login()
                    response = self.post(method, args, options)
            except requests.RequestException as e:
                # Details go to the log only, not to the SCIM client
                logger.error(f"FreeIPA {method} failed: {e}")
                raise BackendError(503, "FreeIPA unreachable")

        if response.status_code != 200:
            raise BackendError(
                503, f"FreeIPA {method}: HTTP {response.status_code}"
            )

        try:
            body = response.json()
            error = body.get('error')
            if error:
                raise FreeIPAError(error['code'], error['message'])
            return body['result']
        except (ValueError, KeyError, AttributeError, TypeError) as e:
            logger.error(f"FreeIPA {method}: unreadable response: {e}")
            raise BackendError(503, f"FreeIPA {method}: unreadable response")


def valid_ssh_key(key: str) -> bool:
    """FreeIPA rejects a whole request on one bad key, so check them first."""
    match = SSH_KEY.match(key.strip())
    if not match:
        return False

    try:
        blob = base64.b64decode(match.group(2), validate=True)
        length = struct.unpack('>I', blob[:4])[0]
    except Exception:
        return False

    return blob[4:4+length] == match.group(1).encode()


def ssh_keys(resource: dict) -> List[str]:
    keys = resource.get(SRAM_USER_EXTENSION, {}).get('sshPublicKey') or []
    if isinstance(keys, str):
        keys = [keys]

    # x509Certificates may also carry SSH keys, see LDAP_Plugin. Real
    # certificates do not pass valid_ssh_key() and are dropped silently.
    certificates = [
        certificate.get('value', '')
        for certificate in resource.get('x509Certificates') or []
    ]

    for key in keys:
        if not valid_ssh_key(key):
            logger.warning(
                f"Ignoring invalid SSH key of {resource.get('userName')}"
            )

    return list(dict.fromkeys(
        key.strip() for key in keys + certificates if valid_ssh_key(key)
    ))


def user_attributes(resource: dict) -> Dict[str, Any]:
    """Map a SCIM User on FreeIPA user attributes."""
    name = resource.get('name') or {}
    display = resource.get('displayName') or name.get('formatted')
    parts = (display or '').split() or [resource['userName']]

    # FreeIPA requires both, SCIM requires neither
    given = name.get('givenName') or parts[0]
    family = name.get('familyName') or parts[-1]

    return {
        'givenname': given,
        'sn': family,
        'cn': display or f"{given} {family}",
        'displayname': display or f"{given} {family}",
        'mail': [
            email['value'] for email in resource.get('emails') or []
            if email.get('value')
        ],
        'ipasshpubkey': ssh_keys(resource)
    }


def numbers(entry: dict, key: str) -> List[int]:
    """FreeIPA returns lists of strings, accept single values as well."""
    values = entry.get(key) or []
    if not isinstance(values, list):
        values = [values]

    result = []
    for value in values:
        try:
            result.append(int(value))
        except (TypeError, ValueError):
            pass

    return result


class IDAllocator(object):
    """Hands out UIDs and GIDs from a dedicated range, upwards only.

    The last number handed out is kept in FreeIPA itself, in the description
    of a non-POSIX group that is visible in the web UI. Each step replaces
    that exact description in a single LDAP modify: when two servers try at
    once, one wins and the others re-read and retry. A number is never handed
    out twice, even after the user or group that had it is gone for good.
    A user gets one number, used as both its UID and its private group GID.
    """

    ATTEMPTS = 100

    def __init__(
        self,
        client: FreeIPAClient,
        minimum: int,
        maximum: int,
        group: str = "scim-id-counter"
    ):
        if not 0 < minimum <= maximum:
            raise Exception(f"Invalid SCIM ID range {minimum}-{maximum}")
        if not group:
            raise Exception("A FreeIPA ID counter group name is required")

        self.client = client
        self.minimum = minimum
        self.maximum = maximum
        self.group = group

    def label(self, last: int) -> str:
        return (
            f"Last ID used: {last}. Counter for the UIDs and GIDs of SCIM "
            f"users and groups, range {self.minimum}-{self.maximum}. "
            "Managed and used by the SCIM server: do not update manually "
            "unless you REALLY know what you are doing."
        )

    def used_in_range(self) -> List[int]:
        """Every UID and GID in the range, staged and preserved included."""
        found = []
        for method, options in (
            ('user_find', {}),
            ('user_find', {'preserved': True}),
            ('stageuser_find', {}),
            ('group_find', {})
        ):
            entries = self.client.call(method, sizelimit=0, **options)
            # Starting below a number in use could hand it out twice
            if entries.get('truncated'):
                raise BackendError(
                    503, f"FreeIPA {method} was truncated, cannot start the "
                    "SCIM ID counter safely"
                )
            for entry in entries['result']:
                found += numbers(entry, 'uidnumber')
                found += numbers(entry, 'gidnumber')

        return [n for n in found if self.minimum <= n <= self.maximum]

    def create(self) -> None:
        """Start above anything already in the range, so nothing clashes."""
        last = max(self.used_in_range(), default=self.minimum - 1)
        logger.warning(
            f"Creating FreeIPA ID counter '{self.group}', last ID used {last}"
        )

        try:
            self.client.call(
                'group_add', self.group,
                description=self.label(last), nonposix=True
            )
        except FreeIPAError as e:
            if e.code != ERR_DUPLICATE:
                raise

    def read(self) -> Tuple[str, int]:
        """The current description of the counter group and its number."""
        try:
            entry = self.client.call('group_show', self.group)['result']
        except FreeIPAError as e:
            if e.code != ERR_NOT_FOUND:
                raise

            self.create()
            entry = self.client.call('group_show', self.group)['result']

        description = entry.get('description') or ''
        if isinstance(description, list):
            description = description[0] if description else ''

        match = ID_COUNTER.search(description)
        if not match:
            raise BackendError(
                503, f"FreeIPA group '{self.group}' holds no SCIM ID counter"
            )

        return description, int(match.group(1))

    def in_use(self, number: int) -> bool:
        """Whether any user, stage user, preserved user or group has it."""
        for method, options in (
            ('user_find', {'uidnumber': number}),
            ('user_find', {'gidnumber': number}),
            ('user_find', {'uidnumber': number, 'preserved': True}),
            ('user_find', {'gidnumber': number, 'preserved': True}),
            ('stageuser_find', {'uidnumber': number}),
            ('stageuser_find', {'gidnumber': number}),
            ('group_find', {'gidnumber': number})
        ):
            if self.client.call(method, **options)['count']:
                return True

        return False

    def allocate(self) -> int:
        """Takes the next number: compare-and-swap on the counter, retried."""
        for _ in range(self.ATTEMPTS):
            description, last = self.read()

            number = max(last + 1, self.minimum)
            if number > self.maximum:
                raise BackendError(
                    503, f"SCIM ID range {self.minimum}-{self.maximum} is full"
                )

            # Fails when another server changed the counter since read()
            try:
                self.client.call(
                    'group_mod', self.group,
                    delattr=f"description={description}",
                    addattr=f"description={self.label(number)}"
                )
            except FreeIPAError as e:
                if e.code in (ERR_ATTR_VALUE_NOT_FOUND, ERR_COLLISION):
                    continue
                raise

            # FreeIPA itself accepts duplicate numbers, so check
            if self.in_use(number):
                logger.warning(f"SCIM ID {number} is used in FreeIPA, skipped")
                continue

            return number

        raise BackendError(503, "Could not allocate a SCIM ID, try again")


class FreeIPADirectory(object):
    """Finds SCIM data in FreeIPA with LDAP searches.

    The JSON-RPC API cannot search on mozillaCustom1, LDAP can. Only reads
    go through here, every write goes through the JSON-RPC API.
    """

    CONTAINERS = {
        'stage': "cn=staged users,cn=accounts,cn=provisioning",
        'active': "cn=users,cn=accounts",
        'group': "cn=groups,cn=accounts"
    }

    def __init__(
        self,
        url: str,
        username: str,
        password: str,
        ca_cert: Optional[str] = None,
        ldap_url: Optional[str] = None,
        timeout: int = 30
    ):
        host = urlparse(url).hostname
        self.url = ldap_url or f"ldaps://{host}"
        self.username = username
        self.password = password
        self.timeout = timeout
        self.lock = threading.Lock()
        self.connection = None
        self.base = None

        location = urlparse(self.url)
        secure = location.scheme == 'ldaps'
        self.server = Server(
            location.hostname,
            port=location.port or (636 if secure else 389),
            use_ssl=secure,
            tls=Tls(
                ca_certs_file=ca_cert, validate=ssl.CERT_REQUIRED
            ) if secure else None,
            get_info=DSA,
            connect_timeout=timeout
        )

    def connect(self) -> Connection:
        if self.connection is None:
            if self.base is None:
                # The rootDSE names the suffix, which is also in the bind DN
                Connection(self.server, auto_bind=True).unbind()
                self.base = self.server.info.other['defaultNamingContext'][0]

            self.connection = Connection(
                self.server,
                user=f"uid={self.username},cn=users,cn=accounts,{self.base}",
                password=self.password,
                auto_bind=True,
                receive_timeout=self.timeout
            )

        return self.connection

    def disconnect(self) -> None:
        if self.connection is not None:
            try:
                self.connection.unbind()
            except Exception:
                pass
        self.connection = None

    def search(
        self,
        container: str,
        key: str,
        id: Optional[str] = None
    ) -> List[Tuple[str, str, Optional[dict]]]:
        """Returns (FreeIPA name, SCIM id, SCIM document) per entry."""
        value = escape_filter_chars(id) if id else '*'

        with self.lock:
            for attempt in (1, 2):
                try:
                    connection = self.connect()
                    connection.search(
                        f"{self.CONTAINERS[container]},{self.base}",
                        f"({ID_ATTRIBUTE}={value})",
                        SUBTREE,
                        attributes=[key, ID_ATTRIBUTE, DOCUMENT_ATTRIBUTE]
                    )
                    break
                except LDAPException as e:
                    # Reconnect once: the server may have closed the session
                    logger.error(f"FreeIPA LDAP search failed: {e}")
                    self.disconnect()
                    if attempt == 2:
                        raise BackendError(503, "FreeIPA LDAP unavailable")

            # ldap3 does not raise on a failed search, it returns what it
            # got: "not found" must not be the answer to an error, such as
            # missing read rights (50) or a size limit (4)
            code = (connection.result or {}).get('result', 0)
            if code != 0:
                logger.error(
                    f"FreeIPA LDAP search in {container} returned {code}: "
                    f"{(connection.result or {}).get('description')}"
                )
                raise BackendError(
                    503, f"FreeIPA LDAP search failed (result {code})"
                )

            found = []
            for entry in connection.response:
                if entry.get('type') != 'searchResEntry':
                    continue
                attributes = entry['attributes']
                document = first(attributes.get(DOCUMENT_ATTRIBUTE))
                try:
                    document = json.loads(document) if document else None
                except ValueError:
                    logger.error(f"Unreadable SCIM data on {entry['dn']}")
                    document = None
                found.append((
                    first(attributes.get(key)),
                    first(attributes.get(ID_ATTRIBUTE)),
                    document
                ))

            return found


def first(value: Any) -> Any:
    if isinstance(value, list):
        return value[0] if value else None
    return value


class FreeIPAPlugin(Plugin):
    """FreeIPA backend: the SCIM document is kept in FreeIPA itself.

    SCIM users and groups get the auxiliary object class mozillaAbPersonAlpha,
    which ships with every FreeIPA server. mozillaCustom1 holds the SCIM id,
    mozillaCustom2 the SCIM document as JSON. A SCIM delete clears both, so
    preserved users and kept groups are no longer SCIM resources.
    """

    containers: Tuple[str, ...] = ()
    key = 'cn'

    # SCIM writes and the reconciler take turns, in this process. With more
    # than one worker process, each runs its own reconciler: use one worker.
    lock = threading.RLock()

    # Listings and filters go through all resources and read each one. The
    # documents come from the one search __iter__ does, instead of one
    # search per resource. Kept per thread, during that pass only, for at
    # most SNAPSHOT_SECONDS, and dropped on any write through this plugin.
    SNAPSHOT_SECONDS = 10
    snapshots = threading.local()
    generation = 0

    def __init__(
        self,
        resource_type: str,
        client: FreeIPAClient,
        directory: FreeIPADirectory
    ):
        super().__init__()

        self.resource_type = resource_type
        self.client = client
        self.directory = directory
        self.description = f"FreeIPA-{resource_type}"

    def find(self, id: str) -> Optional[Tuple[str, str, Optional[dict]]]:
        """Returns (container, FreeIPA name, SCIM document) of a SCIM id."""
        for container in self.containers:
            for name, _, document in self.directory.search(
                container, self.key, id
            ):
                return container, name, document

        return None

    def ipa_name(self, id: str) -> Optional[str]:
        hit = self.find(id)
        return hit[1] if hit else None

    def names(self) -> Dict[str, str]:
        """SCIM id to FreeIPA name of all resources: one search per container."""
        return {
            id: name
            for container in self.containers
            for name, id, _ in self.directory.search(container, self.key)
            if id
        }

    def scim_data(self, id: str, resource: dict, entry: dict) -> dict:
        """Options that store the SCIM document on an entry.

        FreeIPA ignores extra object classes on add, and refuses the fields
        until the class is there. One modify can add both.
        """
        document = json.dumps(resource | {'id': id}, separators=(',', ':'))
        options = {'setattr': [
            f"{ID_ATTRIBUTE}={id}", f"{DOCUMENT_ATTRIBUTE}={document}"
        ]}

        classes = [c.lower() for c in entry.get('objectclass', [])]
        if SCIM_CLASS not in classes:
            options['addattr'] = [f"objectclass={SCIM_CLASS}"]

        return options

    def owner(self, entry: dict) -> Optional[str]:
        """The SCIM id stored on an entry, if any."""
        return first(entry.get(ID_ATTRIBUTE))

    def modify(self, method: str, name: str, **attributes) -> None:
        """A *_mod call that accepts "no modifications" as success."""
        try:
            self.client.call(method, name, **attributes)
        except FreeIPAError as e:
            if e.code != ERR_EMPTY_MODLIST:
                raise

    def provision(self, id: str, resource: dict, hit: Any) -> None:
        raise NotImplementedError

    @staticmethod
    def invalidate() -> None:
        """A write: snapshots taken before it are no longer used."""
        # On the base class: users and groups share one generation
        FreeIPAPlugin.generation += 1

    def snapshot(self) -> Optional[Dict[str, dict]]:
        taken = getattr(self.snapshots, self.description, None)
        if not taken:
            return None
        documents, generation, moment = taken
        if generation != FreeIPAPlugin.generation or \
                time.monotonic() - moment > self.SNAPSHOT_SECONDS:
            return None
        return documents

    def __iter__(self) -> Any:
        logger.debug(f"[__iter__]: {self.description}")

        documents = {}
        for container in self.containers:
            for _, id, document in self.directory.search(container, self.key):
                if id and document:
                    documents.setdefault(id, document)

        setattr(self.snapshots, self.description, (
            documents, FreeIPAPlugin.generation, time.monotonic()
        ))
        try:
            yield from list(documents)
        finally:
            setattr(self.snapshots, self.description, None)

    def __getitem__(self, id: str) -> Any:
        logger.debug(f"[__getitem__]: {self.description}, id:{id}")

        documents = self.snapshot()
        if documents is not None and id in documents:
            return documents[id] | {'id': id}

        hit = self.find(id)
        if not hit or not hit[2]:
            return None

        return hit[2] | {'id': id}

    def __setitem__(self, id: str, details: Any) -> None:
        logger.debug(f"[__setitem__]: {self.description}, id:{id}")

        with self.lock:
            self.invalidate()
            try:
                self.provision(id, json.loads(details), self.find(id))
            finally:
                self.invalidate()


class FreeIPAUserPlugin(FreeIPAPlugin):
    """SCIM Users become stage users, an administrator activates them.

    The user_class marks entries as ours: an account that does not carry it
    (admin, for instance) is never touched, whatever userName SCIM sends.
    An administrator who deletes a stage user rejects it for now: when SRAM
    creates it again, it is staged again, which asks for a closer look.
    """

    containers = ('stage', 'active')
    key = 'uid'

    def __init__(
        self,
        resource_type: str,
        client: FreeIPAClient,
        directory: FreeIPADirectory,
        user_class: str = "scim",
        ids: Optional[IDAllocator] = None
    ):
        super().__init__(resource_type, client, directory)

        self.user_class = user_class
        self.ids = ids

    def lookup(self, name: str) -> Tuple[Optional[str], Dict[str, Any]]:
        """Returns state (active, preserved, stage or None) and the entry."""
        try:
            entry = self.client.call('user_show', name, all=True)['result']
            state = 'preserved' if entry.get('preserved') else 'active'
            return state, entry
        except FreeIPAError as e:
            if e.code != ERR_NOT_FOUND:
                raise

        try:
            entry = self.client.call('stageuser_show', name, all=True)['result']
            return 'stage', entry
        except FreeIPAError as e:
            if e.code != ERR_NOT_FOUND:
                raise

        return None, {}

    def set_active(self, name: str, active: bool) -> None:
        try:
            self.client.call('user_enable' if active else 'user_disable', name)
        except FreeIPAError as e:
            if e.code not in (ERR_ALREADY_ACTIVE, ERR_ALREADY_INACTIVE):
                raise

    def clear(self, name: str, entry: dict) -> None:
        """Removes the SCIM data from an active or preserved user."""
        if self.owner(entry) or entry.get(DOCUMENT_ATTRIBUTE):
            self.modify('user_mod', name, setattr=[
                f"{ID_ATTRIBUTE}=", f"{DOCUMENT_ATTRIBUTE}="
            ])

    def write(
        self, state: str, name: str, id: str, resource: dict, entry: dict
    ) -> None:
        method = 'stageuser_mod' if state == 'stage' else 'user_mod'
        options = {
            k: v for k, v in user_attributes(resource).items()
        } | self.scim_data(id, resource, entry)
        self.modify(method, name, **options)

    def rename(self, state: str, name: str, new_name: str) -> None:
        """Renames separately from other changes, see the stage user quirk."""
        if state == 'active':
            self.client.call('user_mod', name, rename=new_name)
            return

        # FreeIPA renames a stage user, then reports "no matching entry found"
        try:
            self.client.call('stageuser_mod', name, rename=new_name)
        except FreeIPAError as e:
            if e.code != ERR_EMPTY_RESULT or self.lookup(new_name)[0] != 'stage':
                raise

    def create(self, id: str, name: str, resource: dict) -> None:
        """New SCIM user: a new stage user, or an existing SCIM-marked one."""
        state, entry = self.lookup(name)

        if state is None:
            # One number for both the UID and the private group, or FreeIPA
            # takes the GID from its own range at activation
            ids = {}
            if self.ids:
                number = self.ids.allocate()
                ids = {'uidnumber': number, 'gidnumber': number}

            attributes = user_attributes(resource)
            self.client.call(
                'stageuser_add',
                name,
                userclass=[self.user_class],
                **ids,
                **{k: v for k, v in attributes.items() if v}
            )

            # A stage user without SCIM data would be invisible to SCIM
            try:
                self.modify(
                    'stageuser_mod', name, **self.scim_data(id, resource, {})
                )
            except Exception:
                try:
                    self.client.call('stageuser_del', name)
                except Exception as e:
                    logger.error(f"Could not remove stage user {name}: {e}")
                raise
            return

        if self.user_class not in entry.get('userclass', []):
            raise BackendError(
                409, f"FreeIPA user '{name}' exists and is not managed by SCIM"
            )

        if state != 'preserved' and self.owner(entry) not in (None, id):
            raise BackendError(
                409, f"FreeIPA user '{name}' belongs to another SCIM resource"
            )

        # A returning user goes through approval again, and keeps its UID.
        # FreeIPA refuses to stage a user that still has SCIM data.
        if state == 'preserved':
            self.clear(name, entry)
            self.client.call('user_stage', name)
            state, entry = self.lookup(name)

        self.write(state, name, id, resource, entry)

        if state == 'active':
            self.set_active(name, resource.get('active', True))

    def update(self, id: str, name: str, resource: dict, hit: Any) -> None:
        """Known SCIM user: writes the changes, renames, (de)activates."""
        _, current, previous = hit
        state, entry = self.lookup(current)

        # Gone or preserved meanwhile: like any unknown user, stage it again
        if state not in ('stage', 'active'):
            self.create(id, name, resource)
            return

        if name != current and self.lookup(name)[0] is not None:
            raise BackendError(409, f"FreeIPA user '{name}' already exists")

        self.write(state, current, id, resource, entry)

        if name != current:
            self.rename(state, current, name)

        active = resource.get('active', True)
        if state == 'active' and active != (previous or {}).get('active', True):
            self.set_active(name, active)

    def provision(self, id: str, resource: dict, hit: Any) -> None:
        name = resource['userName'].lower()

        if hit:
            self.update(id, name, resource, hit)
        else:
            self.create(id, name, resource)

    def __delitem__(self, id: str) -> None:
        logger.debug(f"[__delitem__]: {self.description}, id:{id}")

        with self.lock:
            self.invalidate()
            try:
                self.remove(id)
            finally:
                self.invalidate()

    def remove(self, id: str) -> None:
        hit = self.find(id)
        if not hit:
            return

        container, name, _ = hit
        if container == 'stage':
            self.client.call('stageuser_del', name)
            return

        # Preserved, so the UID stays reserved; no longer a SCIM resource
        self.client.call('user_del', name, preserve=True)
        try:
            self.clear(name, {ID_ATTRIBUTE: id})
        except FreeIPAError as e:
            logger.error(f"Could not clear SCIM data of {name}: {e.detail}")

    def reconcile(self) -> None:
        """Deactivate users that were staged when SCIM deactivated them."""
        for _, id, document in self.directory.search('active', self.key):
            if not document or document.get('active', True):
                continue

            # Read again: SCIM may have reactivated the user meanwhile
            with self.lock:
                self.invalidate()
                hit = self.find(id)
                if not hit or not hit[2] or hit[2].get('active', True):
                    continue

                state, entry = self.lookup(hit[1])
                if state == 'active' and not entry.get('nsaccountlock'):
                    self.set_active(hit[1], False)


class FreeIPAGroupPlugin(FreeIPAPlugin):
    """SCIM Groups become POSIX groups, named <prefix><urn or displayName>.

    The mandatory prefix keeps SCIM out of FreeIPA's own groups (admins, ...).
    Everything carrying it is SCIM's: members added by hand are removed again.
    """

    containers = ('group',)
    key = 'cn'

    # Members per add or remove call
    CHUNK = 100

    def __init__(
        self,
        resource_type: str,
        client: FreeIPAClient,
        directory: FreeIPADirectory,
        users: FreeIPAUserPlugin,
        prefix: str = "sram-",
        ids: Optional[IDAllocator] = None
    ):
        if not prefix:
            raise Exception("A FreeIPA group prefix is required")
        if ids and ids.group.startswith(prefix):
            raise Exception(
                f"The ID counter group '{ids.group}' must not use '{prefix}'"
            )

        super().__init__(resource_type, client, directory)

        self.users = users
        self.prefix = prefix
        self.ids = ids

    def gid(self) -> Dict[str, int]:
        """A GID from the dedicated range, or nothing to let FreeIPA pick."""
        return {'gidnumber': self.ids.allocate()} if self.ids else {}

    def group_name(self, resource: dict) -> str:
        extension = resource.get(SRAM_GROUP_EXTENSION, {})
        source = extension.get('urn') or resource['displayName']
        slug = re.sub(r'[^a-z0-9_.-]+', '-', source.lower()).strip('-')

        if not slug:
            raise BackendError(400, f"No FreeIPA group name for '{source}'")

        return f"{self.prefix}{slug}"

    def show(self, name: str) -> Optional[Dict[str, Any]]:
        try:
            return self.client.call('group_show', name, all=True)['result']
        except FreeIPAError as e:
            if e.code != ERR_NOT_FOUND:
                raise
        return None

    def ensure_group(self, id: str, name: str, resource: dict) -> dict:
        """Creates or adopts the POSIX group, without SCIM data yet."""
        entry = self.show(name)
        if entry is None:
            self.client.call(
                'group_add', name, description=self.description_of(resource),
                **self.gid()
            )
            return self.show(name)

        if self.owner(entry) not in (None, id):
            raise BackendError(
                409, f"FreeIPA group '{name}' belongs to another SCIM resource"
            )

        if 'gidnumber' not in entry:
            self.client.call('group_mod', name, posix=True, **self.gid())

        return entry

    @staticmethod
    def description_of(resource: dict) -> str:
        extension = resource.get(SRAM_GROUP_EXTENSION, {})
        return extension.get('description') or resource['displayName']

    def sync_members(
        self,
        name: str,
        entry: Dict[str, Any],
        wanted: Set[str]
    ) -> None:
        current = set(entry.get('member_user', []))

        # In chunks: FreeIPA gets slower per member as a group grows, and one
        # call for thousands of members runs into the request timeout
        added = sorted(wanted - current)
        for start in range(0, len(added), self.CHUNK):
            result = self.client.call(
                'group_add_member', name,
                user=added[start:start + self.CHUNK]
            )

            # Failures are reported in the result, not as an error. Users that
            # are still staged are not found: reconcile() adds them later.
            for user, reason in result['failed']['member']['user']:
                logger.info(f"[group {name}] not added: {user}: {reason}")

        removed = sorted(current - wanted)
        for start in range(0, len(removed), self.CHUNK):
            self.client.call(
                'group_remove_member', name,
                user=removed[start:start + self.CHUNK]
            )

    def wanted_members(self, resource: dict) -> Set[str]:
        """FreeIPA names of the members that exist as SCIM users.

        One lookup of all users instead of one per member: a group can have
        thousands of members, and lookups by SCIM id are not indexed.
        """
        members = resource.get('members') or []
        if not members:
            return set()

        names = self.users.names()
        return {
            names[member['value']]
            for member in members if member['value'] in names
        }

    def provision(self, id: str, resource: dict, hit: Any) -> None:
        # The name is fixed at creation, later renames in SRAM do not move it
        name = hit[1] if hit else self.group_name(resource)

        entry = self.ensure_group(id, name, resource)
        self.sync_members(name, entry, self.wanted_members(resource))

        # Stored last: when the members fail, a new group has no SCIM data and
        # is adopted by the next attempt, and an existing one keeps its old
        # document, which the reconciler applies again
        self.modify(
            'group_mod', name, description=self.description_of(resource),
            **self.scim_data(id, resource, entry)
        )

    def __delitem__(self, id: str) -> None:
        """Empty the group but keep it: its GID may own files on disk."""
        logger.debug(f"[__delitem__]: {self.description}, id:{id}")

        with self.lock:
            self.invalidate()
            hit = self.find(id)
            if not hit:
                return

            name = hit[1]
            entry = self.show(name)
            if entry is None:
                return

            self.empty(name, entry)
            self.invalidate()

    def empty(self, name: str, entry: Dict[str, Any]) -> None:
        self.sync_members(name, entry, set())
        self.modify('group_mod', name, setattr=[
            f"{ID_ATTRIBUTE}=", f"{DOCUMENT_ATTRIBUTE}="
        ])

    def reconcile(self) -> None:
        """Add members that were staged at the time of the SCIM write."""
        for name, id, document in self.directory.search('group', self.key):
            if not document or not document.get('members'):
                continue

            try:
                # Read again: SCIM may have changed the members meanwhile
                with self.lock:
                    self.invalidate()
                    hit = self.find(id)
                    entry = self.show(name) if hit and hit[2] else None
                    if entry is not None:
                        self.sync_members(
                            name, entry, self.wanted_members(hit[2])
                        )
            except FreeIPAError as e:
                logger.error(f"[group {name}] reconcile failed: {e.detail}")


def start_reconciler(
    users: FreeIPAUserPlugin,
    groups: FreeIPAGroupPlugin,
    interval: int
) -> Optional[threading.Thread]:
    """Starts the daemon thread "freeipa-reconcile", or nothing for 0.

    FreeIPA does not tell us when a stage user is activated, so poll: apply
    the memberships and deactivations that had to wait for the activation.
    """
    if interval <= 0:
        return None

    stop = threading.Event()

    def run() -> None:
        while not stop.wait(interval):
            try:
                users.reconcile()
                groups.reconcile()
            except Exception as e:
                logger.error(f"FreeIPA reconcile failed: {e}")

    thread = threading.Thread(target=run, name="freeipa-reconcile", daemon=True)
    thread.start()

    return thread
