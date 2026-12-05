import time
from urllib.parse import parse_qs, urlparse

import pytest
from authlib.integrations.base_client import OAuthError

from app import db
from app.blueprints.utils.oidc import OIDCConfig
from app.models import User, AuditLog
from conftest import PASSWORD, create_user, login

ISSUER = 'https://auth.example.test/application/o/ca-manager/'
METADATA = {
    'issuer': ISSUER,
    'authorization_endpoint': 'https://auth.example.test/application/o/authorize/',
    'token_endpoint': 'https://auth.example.test/application/o/token/',
    'userinfo_endpoint': 'https://auth.example.test/application/o/userinfo/',
    'end_session_endpoint': 'https://auth.example.test/application/o/ca-manager/end-session/',
    'jwks_uri': 'https://auth.example.test/application/o/ca-manager/jwks/',
}


class FakeClient:
    """Stands in for the Authlib client: returns canned claims."""

    def __init__(self, claims=None, userinfo=None, error=None):
        self.claims = claims or {}
        self.extra = userinfo or {}
        self.error = error

    def authorize_redirect(self, redirect_uri):
        from flask import redirect
        self.redirect_uri = redirect_uri
        return redirect(METADATA['authorization_endpoint'])

    def authorize_access_token(self):
        if self.error:
            raise self.error
        return {'access_token': 'at', 'id_token': 'idt', 'userinfo': dict(self.claims)}

    def load_server_metadata(self):
        return METADATA

    def userinfo(self, token):
        return self.extra

    def logout_redirect(self, post_logout_redirect_uri, id_token_hint):
        from flask import redirect
        return redirect(f"{METADATA['end_session_endpoint']}?id_token_hint={id_token_hint}"
                        f"&post_logout_redirect_uri={post_logout_redirect_uri}")


def make_cfg(**kwargs):
    base = dict(issuer=ISSUER, client_id='ca-manager', client_secret='s3cret')
    base.update(kwargs)
    return OIDCConfig(**base)


@pytest.fixture
def sso(make_app):
    """Return a factory building (app, client, fake) with SSO configured."""
    def _make(claims=None, userinfo=None, error=None, **cfg):
        app = make_app(OIDC=make_cfg(**cfg))
        fake = FakeClient(claims, userinfo, error)
        app.extensions['oidc_client'] = fake
        return app, app.test_client(), fake
    return _make


def sso_login(client, next_url=None):
    url = '/login/sso' + (f'?next={next_url}' if next_url else '')
    first = client.get(url)
    assert first.status_code == 302
    return client.get('/login/sso/callback?code=c&state=s')


# --- configuration ----------------------------------------------------------

def test_config_from_env(monkeypatch):
    monkeypatch.setenv('OIDC_ISSUER', ISSUER)
    monkeypatch.setenv('OIDC_CLIENT_ID', 'cid')
    monkeypatch.setenv('OIDC_SCOPES', 'profile email')
    monkeypatch.setenv('OIDC_ADMIN_GROUPS', 'ca-admins, infra ')
    monkeypatch.setenv('OIDC_DEFAULT_ROLE', 'bogus')
    cfg = OIDCConfig.from_env()
    assert cfg.enabled
    assert cfg.metadata_url == ISSUER + '.well-known/openid-configuration'
    assert cfg.scopes == 'openid profile email'
    assert cfg.admin_groups == {'ca-admins', 'infra'}
    assert cfg.default_role == 'viewer'


def test_disabled_without_config(monkeypatch, app, client):
    for name in ('OIDC_ISSUER', 'OIDC_DISCOVERY_URL', 'OIDC_CLIENT_ID'):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv('OIDC_DISABLE_PASSWORD_LOGIN', 'true')
    cfg = OIDCConfig.from_env()
    assert not cfg.enabled and not cfg.disable_password_login
    create_user(app)
    assert client.get('/login/sso').status_code == 404
    assert b'Sign in with' not in client.get('/login').data


def test_real_client_redirect_uses_pkce_and_nonce(make_app):
    app = make_app(OIDC=make_cfg())
    create_user(app)
    client_app = app.extensions['oidc_client']
    client_app.server_metadata = dict(METADATA, _loaded_at=time.time())
    r = app.test_client().get('/login/sso')
    assert r.status_code == 302
    location = urlparse(r.headers['Location'])
    params = parse_qs(location.query)
    assert location.netloc == 'auth.example.test'
    assert params['client_id'] == ['ca-manager']
    assert params['redirect_uri'] == ['http://localhost/login/sso/callback']
    assert params['code_challenge_method'] == ['S256']
    assert 'nonce' in params and 'state' in params
    assert 'openid' in params['scope'][0].split()


# --- login page -------------------------------------------------------------

def test_login_page_shows_sso_button(sso):
    app, client, _ = sso(provider_name='authentik')
    create_user(app)
    page = client.get('/login').data
    assert b'Sign in with authentik' in page
    assert b'name="password"' in page


def test_password_login_can_be_disabled(sso):
    app, client, _ = sso(disable_password_login=True)
    create_user(app)
    assert b'name="password"' not in client.get('/login').data
    r = login(client)
    assert r.status_code == 200 and b'Password sign-in is disabled' in r.data
    assert client.get('/dashboard').status_code == 302


def test_redirect_uri_override(sso):
    app, client, fake = sso(redirect_uri='https://ca.example.test/login/sso/callback')
    create_user(app)
    client.get('/login/sso')
    assert fake.redirect_uri == 'https://ca.example.test/login/sso/callback'


# --- provisioning -----------------------------------------------------------

def test_first_sso_user_becomes_admin(sso):
    app, client, _ = sso(claims={'sub': 'u1', 'preferred_username': 'alice'}, auto_create=False)
    r = sso_login(client)
    assert r.status_code == 302 and r.headers['Location'] == '/dashboard'
    with app.app_context():
        user = User.query.one()
        assert user.username == 'alice' and user.role == 'admin' and user.oidc_sub == 'u1'
        assert not user.has_password and not user.check_password('')
        assert AuditLog.query.filter_by(action='user_create').one().detail == 'admin (sso, setup)'


def test_new_user_gets_default_role(sso):
    app, client, _ = sso(claims={'sub': 'u2', 'preferred_username': 'bob'})
    create_user(app)
    sso_login(client)
    assert client.get('/dashboard').status_code == 200
    with app.app_context():
        assert User.query.filter_by(username='bob').one().role == 'viewer'


def test_auto_create_disabled_refuses_unknown_users(sso):
    app, client, _ = sso(claims={'sub': 'u2', 'preferred_username': 'bob'}, auto_create=False)
    create_user(app)
    r = sso_login(client)
    assert r.headers['Location'] == '/login'
    assert b'No CA Manager account' in client.get('/login').data
    with app.app_context():
        assert User.query.count() == 1


@pytest.mark.parametrize('groups, role', [
    (['ca-admins'], 'admin'),
    (['ca-operators', 'ca-admins'], 'admin'),
    (['ca-operators'], 'operator'),
    ('ca-viewers', 'viewer'),
    (['other'], 'viewer'),
])
def test_group_role_mapping(sso, groups, role):
    app, client, _ = sso(claims={'sub': 'u3', 'preferred_username': 'carol', 'groups': groups},
                         admin_groups={'ca-admins'}, operator_groups={'ca-operators'},
                         viewer_groups={'ca-viewers'})
    create_user(app)
    sso_login(client)
    with app.app_context():
        assert User.query.filter_by(username='carol').one().role == role


def test_default_role_none_refuses_users_outside_groups(sso):
    app, client, _ = sso(claims={'sub': 'u3', 'preferred_username': 'carol', 'groups': ['other']},
                         admin_groups={'ca-admins'}, default_role='none')
    create_user(app)
    r = sso_login(client)
    assert r.headers['Location'] == '/login'
    with app.app_context():
        assert User.query.filter_by(username='carol').first() is None


def test_role_is_resynced_on_each_login(sso):
    app, client, fake = sso(claims={'sub': 'u4', 'preferred_username': 'dave', 'groups': ['ca-admins']},
                            admin_groups={'ca-admins'}, default_role='none')
    create_user(app)
    sso_login(client)
    client.post('/logout')
    fake.claims['groups'] = ['ca-operators']
    r = sso_login(client)
    assert r.headers['Location'] == '/login'  # no longer in an allowed group
    with app.app_context():
        assert User.query.filter_by(username='dave').one().role == 'admin'  # refused, unchanged


def test_role_sync_demotes(sso):
    app, client, fake = sso(claims={'sub': 'u4', 'preferred_username': 'dave', 'groups': ['ca-admins']},
                            admin_groups={'ca-admins'})
    create_user(app)
    sso_login(client)
    client.post('/logout')
    fake.claims['groups'] = []
    sso_login(client)
    with app.app_context():
        assert User.query.filter_by(username='dave').one().role == 'viewer'
        assert AuditLog.query.filter_by(action='user_role_sync').count() == 1


def test_groups_from_userinfo_endpoint(sso):
    app, client, _ = sso(claims={'sub': 'u5', 'preferred_username': 'erin'},
                         userinfo={'sub': 'u5', 'groups': ['ca-admins']},
                         admin_groups={'ca-admins'})
    create_user(app)
    sso_login(client)
    with app.app_context():
        assert User.query.filter_by(username='erin').one().role == 'admin'


def test_userinfo_with_other_subject_is_ignored(sso):
    app, client, _ = sso(claims={'sub': 'u5', 'preferred_username': 'erin'},
                         userinfo={'sub': 'someone-else', 'groups': ['ca-admins']},
                         admin_groups={'ca-admins'})
    create_user(app)
    sso_login(client)
    with app.app_context():
        assert User.query.filter_by(username='erin').one().role == 'viewer'


def test_existing_local_user_not_linked_by_default(sso):
    app, client, _ = sso(claims={'sub': 'u6', 'preferred_username': 'admin'})
    create_user(app)
    r = sso_login(client)
    assert r.headers['Location'] == '/login'
    with app.app_context():
        assert User.query.filter_by(username='admin').one().oidc_sub is None


def test_existing_local_user_linked_when_enabled(sso):
    app, client, _ = sso(claims={'sub': 'u6', 'preferred_username': 'admin'}, link_existing=True)
    create_user(app)
    sso_login(client)
    assert client.get('/dashboard').status_code == 200
    with app.app_context():
        user = User.query.filter_by(username='admin').one()
        assert user.oidc_sub == 'u6' and user.check_password(PASSWORD)


def test_user_already_linked_to_other_identity_is_not_relinked(sso):
    app, client, _ = sso(claims={'sub': 'u7', 'preferred_username': 'admin'}, link_existing=True)
    create_user(app, oidc_sub='different')
    r = sso_login(client)
    assert r.headers['Location'] == '/login'


def test_username_claim_fallback(sso):
    app, client, _ = sso(claims={'sub': 'u8', 'email': 'frank@example.test'},
                         username_claim='nickname')
    create_user(app)
    sso_login(client)
    with app.app_context():
        assert User.query.filter_by(oidc_sub='u8').one().username == 'frank@example.test'


def test_sso_bypasses_local_totp_and_lockout(sso):
    app, client, _ = sso(claims={'sub': 'u9', 'preferred_username': 'admin'}, link_existing=True)
    create_user(app, totp_enabled=True, totp_secret='JBSWY3DPEHPK3PXP')
    r = sso_login(client)
    assert r.headers['Location'] == '/dashboard'


# --- redirects and errors ---------------------------------------------------

def test_next_url_is_kept_and_sanitized(sso):
    app, client, _ = sso(claims={'sub': 'u1', 'preferred_username': 'admin'}, link_existing=True)
    create_user(app)
    assert sso_login(client, '/settings/').headers['Location'] == '/settings/'
    client.post('/logout')
    assert sso_login(client, 'https://evil.example/').headers['Location'] == '/dashboard'


def test_provider_error_is_reported(sso):
    app, client, _ = sso(error=OAuthError(error='access_denied', description='User denied'))
    create_user(app)
    r = sso_login(client)
    assert r.headers['Location'] == '/login'
    assert b'User denied' in client.get('/login').data


def test_unexpected_error_is_reported(sso):
    app, client, _ = sso(error=RuntimeError('boom'))
    create_user(app)
    assert sso_login(client).headers['Location'] == '/login'
    assert b'Single sign-on failed' in client.get('/login').data


def test_missing_subject_is_refused(sso):
    app, client, _ = sso(claims={'preferred_username': 'x'})
    create_user(app)
    assert sso_login(client).headers['Location'] == '/login'


# --- logout and account page ------------------------------------------------

def test_logout_redirects_to_provider(sso):
    app, client, _ = sso(claims={'sub': 'u1', 'preferred_username': 'bob'})
    create_user(app)
    sso_login(client)
    r = client.post('/logout')
    assert r.headers['Location'].startswith(METADATA['end_session_endpoint'])
    assert 'id_token_hint=idt' in r.headers['Location']
    assert client.get('/dashboard').status_code == 302


def test_logout_from_provider_can_be_disabled(sso):
    app, client, _ = sso(claims={'sub': 'u1', 'preferred_username': 'bob'}, logout_from_provider=False)
    create_user(app)
    sso_login(client)
    assert client.post('/logout').headers['Location'] == '/login'


def test_password_logout_stays_local(sso):
    app, client, _ = sso()
    create_user(app)
    login(client)
    assert client.post('/logout').headers['Location'] == '/login'


def test_account_page_for_sso_only_user(sso):
    app, client, _ = sso(claims={'sub': 'u1', 'preferred_username': 'bob'})
    create_user(app)
    sso_login(client)
    page = client.get('/account/').data
    assert b'linked to' in page and b'Change Password' not in page


def test_users_list_shows_sso_badge(sso):
    app, client, _ = sso(claims={'sub': 'u1', 'preferred_username': 'bob'}, link_existing=True)
    create_user(app, 'bob')
    sso_login(client)
    assert b'>SSO</span>' in client.get('/users/').data


def test_sso_user_cannot_use_login_form(sso):
    app, client, _ = sso(claims={'sub': 'u1', 'preferred_username': 'bob'})
    create_user(app)
    sso_login(client)
    client.post('/logout')
    r = login(client, 'bob', '!sso')
    assert b'Invalid username or password' in r.data


def test_setup_page_offers_sso(sso):
    app, client, _ = sso()
    assert b'Sign in with SSO' in client.get('/setup').data
