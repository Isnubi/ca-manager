"""OpenID Connect single sign-on (e.g. authentik, Keycloak, Authelia).

Configured entirely through environment variables so that the client secret
never lands in the database and a bad value cannot be saved from the web UI
and lock everyone out. SSO is enabled when OIDC_ISSUER (or
OIDC_DISCOVERY_URL) and OIDC_CLIENT_ID are set.
"""
import logging
import os
from dataclasses import dataclass, field
from urllib.parse import urljoin

from flask import current_app

logger = logging.getLogger(__name__)

ROLES = ('admin', 'operator', 'viewer')


def _flag(name, default):
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    return value.strip().lower() in ('1', 'true', 'yes', 'on')


def _list(name):
    return {item.strip() for item in os.environ.get(name, '').split(',') if item.strip()}


@dataclass
class OIDCConfig:
    issuer: str = ''
    discovery_url: str = ''
    client_id: str = ''
    client_secret: str = ''
    scopes: str = 'openid profile email'
    provider_name: str = 'SSO'
    redirect_uri: str = ''
    username_claim: str = 'preferred_username'
    groups_claim: str = 'groups'
    admin_groups: set = field(default_factory=set)
    operator_groups: set = field(default_factory=set)
    viewer_groups: set = field(default_factory=set)
    default_role: str = 'viewer'
    auto_create: bool = True
    link_existing: bool = False
    disable_password_login: bool = False
    logout_from_provider: bool = True

    @property
    def enabled(self):
        return bool((self.issuer or self.discovery_url) and self.client_id)

    @property
    def metadata_url(self):
        if self.discovery_url:
            return self.discovery_url
        return self.issuer.rstrip('/') + '/.well-known/openid-configuration'

    @property
    def maps_roles(self):
        return bool(self.admin_groups or self.operator_groups or self.viewer_groups)

    @classmethod
    def from_env(cls):
        default_role = os.environ.get('OIDC_DEFAULT_ROLE', 'viewer').strip().lower() or 'viewer'
        if default_role not in ROLES + ('none',):
            logger.warning('OIDC_DEFAULT_ROLE=%r is invalid; using "viewer".', default_role)
            default_role = 'viewer'
        cfg = cls(
            issuer=os.environ.get('OIDC_ISSUER', '').strip(),
            discovery_url=os.environ.get('OIDC_DISCOVERY_URL', '').strip(),
            client_id=os.environ.get('OIDC_CLIENT_ID', '').strip(),
            client_secret=os.environ.get('OIDC_CLIENT_SECRET', '').strip(),
            scopes=os.environ.get('OIDC_SCOPES', '').strip() or 'openid profile email',
            provider_name=os.environ.get('OIDC_PROVIDER_NAME', '').strip() or 'SSO',
            redirect_uri=os.environ.get('OIDC_REDIRECT_URI', '').strip(),
            username_claim=os.environ.get('OIDC_USERNAME_CLAIM', '').strip() or 'preferred_username',
            groups_claim=os.environ.get('OIDC_GROUPS_CLAIM', '').strip() or 'groups',
            admin_groups=_list('OIDC_ADMIN_GROUPS'),
            operator_groups=_list('OIDC_OPERATOR_GROUPS'),
            viewer_groups=_list('OIDC_VIEWER_GROUPS'),
            default_role=default_role,
            auto_create=_flag('OIDC_AUTO_CREATE', True),
            link_existing=_flag('OIDC_LINK_EXISTING_USERS', False),
            disable_password_login=_flag('OIDC_DISABLE_PASSWORD_LOGIN', False),
            logout_from_provider=_flag('OIDC_LOGOUT_FROM_PROVIDER', True),
        )
        if 'openid' not in cfg.scopes.split():
            cfg.scopes = 'openid ' + cfg.scopes
        if cfg.disable_password_login and not cfg.enabled:
            logger.warning('OIDC_DISABLE_PASSWORD_LOGIN is set but OIDC is not configured; '
                           'keeping password login enabled.')
            cfg.disable_password_login = False
        return cfg


def init_oidc(app):
    """Read the configuration and register the OIDC client on app."""
    cfg = app.config.get('OIDC') or OIDCConfig.from_env()
    app.config['OIDC'] = cfg
    app.extensions['oidc_client'] = None
    if not cfg.enabled:
        return
    from authlib.integrations.flask_client import OAuth
    oauth = OAuth(app)
    app.extensions['oidc_client'] = oauth.register(
        name='oidc',
        client_id=cfg.client_id,
        client_secret=cfg.client_secret or None,
        server_metadata_url=cfg.metadata_url,
        client_kwargs={
            'scope': cfg.scopes,
            'code_challenge_method': 'S256',
            # Public clients (no secret) authenticate with PKCE only.
            'token_endpoint_auth_method': (
                'client_secret_basic' if cfg.client_secret else 'none'),
        },
    )
    logger.info('OIDC single sign-on enabled (%s).', cfg.metadata_url)


def get_config():
    return current_app.config['OIDC']


def get_client():
    return current_app.extensions.get('oidc_client')


def external_url(endpoint_path):
    """Absolute URL for a local path, based on OIDC_REDIRECT_URI when set.

    Behind a reverse proxy the request host and scheme may be wrong, so the
    configured redirect URI is the most reliable base.
    """
    from flask import request
    cfg = get_config()
    base = cfg.redirect_uri or request.host_url
    return urljoin(base, endpoint_path)


class SSODenied(Exception):
    """The identity provider authenticated the user but access is refused."""


def extract_groups(claims, groups_claim):
    value = claims.get(groups_claim)
    if value is None:
        return set()
    if isinstance(value, str):
        return {value}
    if isinstance(value, (list, tuple, set)):
        return {str(v) for v in value}
    return set()


def role_for_groups(cfg, groups):
    """Return the role granted by group membership, or None if no group matches."""
    if groups & cfg.admin_groups:
        return 'admin'
    if groups & cfg.operator_groups:
        return 'operator'
    if groups & cfg.viewer_groups:
        return 'viewer'
    return None


def resolve_role(cfg, claims):
    """Role for an SSO user, or None when the user must be refused.

    With group mapping configured, the user's groups decide the role and
    OIDC_DEFAULT_ROLE applies to users in none of the groups ("none" refuses
    them). Without group mapping, OIDC_DEFAULT_ROLE is the role of new users.
    """
    role = None
    if cfg.maps_roles:
        role = role_for_groups(cfg, extract_groups(claims, cfg.groups_claim))
    if role is None and cfg.default_role != 'none':
        role = cfg.default_role
    return role


def username_from_claims(cfg, claims):
    for claim in (cfg.username_claim, 'preferred_username', 'email', 'sub'):
        value = claims.get(claim)
        if isinstance(value, str) and value.strip():
            return value.strip()[:80]
    return None


def provision_user(claims):
    """Find, link or create the local user for verified OIDC claims.

    Returns (user, created). Raises SSODenied when access is refused.
    The caller commits.
    """
    from app import db
    from app.models import User, AuditLog

    cfg = get_config()
    sub = claims.get('sub')
    if not sub:
        raise SSODenied('The identity provider did not return a subject identifier.')
    sub = str(sub)

    first_user = not db.session.query(User).count()
    user = User.query.filter_by(oidc_sub=sub).first()

    if user is None:
        username = username_from_claims(cfg, claims)
        if not username:
            raise SSODenied('The identity provider did not return a username.')
        existing = User.query.filter_by(username=username).first()
        if existing is not None:
            if existing.oidc_sub is None and cfg.link_existing:
                existing.oidc_sub = sub
                user = existing
                db.session.add(AuditLog(action='user_sso_link', target=username,
                                        detail='linked to SSO identity', user_id=user.id))
            else:
                raise SSODenied(f'A local account named "{username}" already exists and is '
                                f'not linked to this SSO identity. Ask an administrator.')
        else:
            if not (cfg.auto_create or first_user):
                raise SSODenied('No CA Manager account is linked to this SSO identity. '
                                'Ask an administrator.')
            # The very first account of a fresh install is always an admin,
            # like the one created on the setup page.
            role = 'admin' if first_user else resolve_role(cfg, claims)
            if role is None:
                raise SSODenied('Your SSO account is not in a group allowed to use CA Manager.')
            user = User(username=username, role=role, oidc_sub=sub,
                        password_hash=User.NO_PASSWORD)
            user.rotate_session_token()
            db.session.add(user)
            db.session.flush()
            db.session.add(AuditLog(action='user_create', target=username,
                                    detail=f'{role} (sso{", setup" if first_user else ""})',
                                    user_id=user.id))
            return user, True

    # Keep the role in sync with the identity provider's groups.
    if cfg.maps_roles:
        role = resolve_role(cfg, claims)
        if role is None:
            raise SSODenied('Your SSO account is not in a group allowed to use CA Manager.')
        if role != user.role:
            db.session.add(AuditLog(action='user_role_sync', target=user.username,
                                    detail=f'{user.role} -> {role} (sso groups)',
                                    user_id=user.id))
            user.role = role

    return user, False
