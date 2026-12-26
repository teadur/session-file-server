import base64
import time

import pytest
from nacl.signing import SigningKey

from fileserver import advanced, config


def issue_token(issuer, *, audience='advanced-files-1', scope='files:advanced-upload', ttl=3600):
    now = int(time.time())
    claims = {
        'iss': 'advanced-entitlement-issuer-v1',
        'aud': audience,
        'scope': [scope],
        'sub': 'ephemeral-upload-subject',
        'iat': now,
        'exp': now + ttl,
        'jti': 'test-token',
        'quotaClass': 'standard',
        'version': 1,
    }
    payload = (
        base64.urlsafe_b64encode(advanced.canonical_json(claims).encode()).decode().rstrip('=')
    )
    signing_input = f'v1.{payload}'
    signature = issuer.sign(signing_input.encode()).signature
    sig = base64.urlsafe_b64encode(signature).decode().rstrip('=')
    return f'{signing_input}.{sig}'


def test_verify_token_ok():
    issuer = SigningKey.generate()
    claims = advanced.verify_token(
        issue_token(issuer),
        issuer_public_key_hex=issuer.verify_key.encode().hex(),
        audience='advanced-files-1',
        scope='files:advanced-upload',
    )
    assert claims['aud'] == 'advanced-files-1'


@pytest.mark.parametrize(
    'overrides,expected',
    [
        ({'audience': 'advanced-sogs-1'}, 'ENTITLEMENT_WRONG_AUDIENCE'),
        ({'scope': 'community:advanced'}, 'ENTITLEMENT_SCOPE_MISSING'),
        ({'ttl': -10}, 'ENTITLEMENT_EXPIRED'),
    ],
)
def test_verify_token_rejections(overrides, expected):
    issuer = SigningKey.generate()
    with pytest.raises(advanced.EntitlementError) as exc:
        advanced.verify_token(
            issue_token(issuer, **overrides),
            issuer_public_key_hex=issuer.verify_key.encode().hex(),
            audience='advanced-files-1',
            scope='files:advanced-upload',
        )
    assert exc.value.reason == expected


def test_verify_token_bad_signature_and_malformed():
    issuer = SigningKey.generate()
    other = SigningKey.generate()
    with pytest.raises(advanced.EntitlementError) as exc:
        advanced.verify_token(
            issue_token(issuer),
            issuer_public_key_hex=other.verify_key.encode().hex(),
            audience='advanced-files-1',
            scope='files:advanced-upload',
        )
    assert exc.value.reason == 'ENTITLEMENT_BAD_SIGNATURE'

    with pytest.raises(advanced.EntitlementError) as exc:
        advanced.verify_token(
            'not-a-token',
            issuer_public_key_hex=issuer.verify_key.encode().hex(),
            audience='advanced-files-1',
            scope='files:advanced-upload',
        )
    assert exc.value.reason == 'ENTITLEMENT_MALFORMED'


def test_upload_gating(client, monkeypatch):
    issuer = SigningKey.generate()
    monkeypatch.setattr(config, 'ADVANCED_SUBSCRIPTION_ENABLED', True)
    monkeypatch.setattr(
        config, 'ADVANCED_SUBSCRIPTION_ISSUER_ED_PK', issuer.verify_key.encode().hex()
    )

    # No entitlement: upload and extend are forbidden.
    r = client.post('/file', data=b'hello')
    assert r.status_code == 403
    assert r.json['error'] == 'ENTITLEMENT_REQUIRED'

    r = client.post('/file/' + 'a' * 44 + '/extend')
    assert r.status_code == 403
    assert r.json['error'] == 'ENTITLEMENT_REQUIRED'

    # Valid entitlement passes the gate (oversize body then fails size check,
    # proving we got past entitlement without needing a database).
    headers = {'X-Advanced-Entitlement': issue_token(issuer)}
    r = client.post('/file', data=b'x' * (config.MAX_FILE_SIZE + 1), headers=headers)
    assert r.status_code == 413

    # Capabilities advertises the gate; downloads stay free (404, not 403,
    # for a nonexistent file without any token).
    r = client.get('/capabilities')
    assert r.status_code == 200
    assert 'entitlement-v1' in r.json['capabilities']
    assert r.json['advanced']['downloads_free'] is True

    r = client.get('/file/does-not-exist')
    assert r.status_code == 404
