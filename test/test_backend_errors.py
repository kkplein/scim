# test_backend_errors.py
"""A backend failure reaches the SCIM client with its own status.

Backends can raise an HTTPException, for instance 503 when the system behind
them is unreachable, or 409 when it refuses a write. Before, the routers and
services turned every exception into a 404, so a client could not tell an
outage or a conflict from a missing resource. Not specific to any backend.
"""

import pytest

from fastapi import HTTPException

HEADERS = {'x-api-key': 'secret'}
USER = {'userName': 'alice', 'active': True}
GROUP = {'displayName': 'Team', 'members': []}


class FailingBackend(object):
    """A backend whose target system is down."""

    def __init__(self, status=503):
        self.status = status

    def fail(self, *args):
        raise HTTPException(status_code=self.status, detail="backend down")

    def id(self, _):
        return 'id1'

    __iter__ = __getitem__ = __setitem__ = __delitem__ = fail


class RefusingBackend(object):
    """A backend that is empty, and refuses every write with a conflict."""

    def id(self, _):
        return 'id1'

    def __iter__(self):
        return iter(())

    def __getitem__(self, id):
        return None

    def __setitem__(self, id, details):
        raise HTTPException(status_code=409, detail="refused by backend")


@pytest.fixture
def down(test_app, monkeypatch):
    monkeypatch.setattr('data.users.Users', FailingBackend())
    monkeypatch.setattr('data.groups.Groups', FailingBackend())
    return test_app


@pytest.fixture
def refusing(test_app, monkeypatch):
    monkeypatch.setattr('data.users.Users', RefusingBackend())
    monkeypatch.setattr('data.groups.Groups', RefusingBackend())
    return test_app


@pytest.mark.parametrize('path', ['/Users', '/Groups'])
def test_listing_reports_outage(down, path):
    response = down.get(path, headers=HEADERS)

    assert response.status_code == 503
    assert response.json()['detail'] == "backend down"


def test_filter_reports_outage(down):
    response = down.get(
        '/Users', headers=HEADERS, params={'filter': 'userName eq "alice"'}
    )

    assert response.status_code == 503


@pytest.mark.parametrize('path, body', [('/Users', USER), ('/Groups', GROUP)])
def test_create_reports_outage(down, path, body):
    response = down.post(path, headers=HEADERS, json=body)

    assert response.status_code == 503


@pytest.mark.parametrize('path, body', [('/Users', USER), ('/Groups', GROUP)])
def test_create_reports_conflict(refusing, path, body):
    response = refusing.post(path, headers=HEADERS, json=body)

    assert response.status_code == 409
    assert response.json()['detail'] == "refused by backend"


def bulk(client, *operations):
    return client.post('/Bulk', headers=HEADERS, json={
        'schemas': ['urn:ietf:params:scim:api:messages:2.0:BulkRequest'],
        'Operations': list(operations)
    })


def test_bulk_reports_outage_per_operation(down):
    response = bulk(
        down,
        {'method': 'POST', 'path': '/Users', 'bulkId': 'a', 'data': USER},
        {'method': 'POST', 'path': '/Groups', 'bulkId': 'b', 'data': GROUP}
    )

    assert response.status_code == 200
    operations = response.json()['Operations']
    assert [op['status'] for op in operations] == ['503', '503']
    assert [op['bulkId'] for op in operations] == ['a', 'b']
    assert operations[0]['response']['detail'] == "backend down"


def test_bulk_reports_conflict_per_operation(refusing):
    response = bulk(
        refusing,
        {'method': 'POST', 'path': '/Users', 'bulkId': 'a', 'data': USER}
    )

    assert response.json()['Operations'][0]['status'] == '409'
