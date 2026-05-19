# -*- encoding: utf-8 -*-
"""
OIDC / OAuth2 single sign-on for FreeTAKServer-UI.

Disabled unless ``OIDC_ISSUER`` is set in app config. When enabled, the
following routes are added to ``base_blueprint``:

  GET  /oidc/login     - kick off authorization-code + PKCE flow
  GET  /oidc/callback  - exchange code, validate ID token, log the user in
  GET  /oidc/logout    - end the local session and clear OIDC state

The local username / password flow in ``app/base/routes.py`` is left
untouched, so a deployment without OIDC configured behaves exactly as
before.
"""

from logging import getLogger
from urllib.parse import urljoin

from authlib.integrations.flask_client import OAuth
from flask import current_app, redirect, request, session, url_for
from flask_login import login_user, logout_user

from app import db
from app.base import blueprint
from app.base.models import User

logger = getLogger(__name__)

# Module-level OAuth registry. Initialised lazily by ``init_oidc`` so that
# importing this module in an OIDC-disabled deployment is harmless.
oauth = OAuth()

_OIDC_CLIENT_NAME = 'fts_oidc'
_UID_MAX_LEN = 25  # matches ``User.uid`` column width


def is_enabled(app=None) -> bool:
    """Return True when OIDC is configured for the current app."""
    cfg = (app or current_app).config
    return bool(cfg.get('OIDC_ISSUER') and cfg.get('OIDC_CLIENT_ID'))


def init_oidc(app) -> None:
    """Wire Authlib + register OIDC routes onto base_blueprint.

    Safe to call unconditionally; does nothing if OIDC is not configured.
    """
    if not is_enabled(app):
        logger.info("OIDC disabled (FTS_UI_OIDC_ISSUER not set)")
        return

    issuer = app.config['OIDC_ISSUER'].rstrip('/')
    discovery_url = urljoin(issuer + '/', '.well-known/openid-configuration')

    oauth.init_app(app)
    oauth.register(
        name=_OIDC_CLIENT_NAME,
        client_id=app.config['OIDC_CLIENT_ID'],
        client_secret=app.config.get('OIDC_CLIENT_SECRET'),
        server_metadata_url=discovery_url,
        client_kwargs={
            'scope': app.config.get('OIDC_SCOPES', 'openid profile email'),
            'code_challenge_method': 'S256',
        },
    )
    logger.info("OIDC enabled (issuer=%s)", issuer)


def _client():
    return getattr(oauth, _OIDC_CLIENT_NAME)


def _resolve_uid(claims: dict) -> str:
    """Pick a stable, ``User.uid``-shaped identifier from token claims."""
    claim_name = current_app.config.get('OIDC_USERNAME_CLAIM', 'preferred_username')
    candidate = claims.get(claim_name) or claims.get('email') or claims.get('sub') or ''
    candidate = str(candidate)
    if len(candidate) > _UID_MAX_LEN:
        # Trim from the right so collisions with similarly-prefixed users are
        # less likely than with a left-trim.
        candidate = candidate[-_UID_MAX_LEN:]
    return candidate


def _get_or_create_user(uid: str) -> User:
    user = User.query.filter_by(uid=uid).first()
    if user is None:
        user = User(uid=uid)
        db.session.add(user)
        db.session.commit()
    return user


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@blueprint.route('/oidc/login')
def oidc_login():
    if not is_enabled():
        return redirect(url_for('base_blueprint.login'))
    redirect_uri = (
        current_app.config.get('OIDC_REDIRECT_URI')
        or url_for('base_blueprint.oidc_callback', _external=True)
    )
    return _client().authorize_redirect(redirect_uri)


@blueprint.route('/oidc/callback')
def oidc_callback():
    if not is_enabled():
        return redirect(url_for('base_blueprint.login'))
    try:
        token = _client().authorize_access_token()
    except Exception as exc:  # authlib raises a variety of subclasses
        logger.warning("OIDC callback failed: %s", exc)
        return redirect(url_for('base_blueprint.login') + '?msg=SSO+sign-in+failed')

    claims = token.get('userinfo') or {}
    if not claims:
        # Some IdPs don't ship userinfo in the token bundle; fetch it.
        try:
            claims = _client().userinfo(token=token)
        except Exception as exc:
            logger.warning("OIDC userinfo fetch failed: %s", exc)
            return redirect(url_for('base_blueprint.login') + '?msg=SSO+sign-in+failed')

    uid = _resolve_uid(claims)
    if not uid:
        logger.warning("OIDC login produced empty uid for claims=%r", list(claims.keys()))
        return redirect(url_for('base_blueprint.login') + '?msg=SSO+sign-in+failed')

    user = _get_or_create_user(uid)
    login_user(user)
    session['oidc_subject'] = claims.get('sub')
    return redirect(url_for('base_blueprint.route_default'))


@blueprint.route('/oidc/logout')
def oidc_logout():
    """Local logout. Mirrors /logout but clears OIDC session state too."""
    try:
        from flask_login import current_user
        if current_user.is_authenticated:
            db.session.delete(current_user)
            db.session.commit()
    except Exception as exc:
        logger.debug("OIDC logout cleanup skipped: %s", exc)
    logout_user()
    session.pop('oidc_subject', None)
    return redirect(url_for('base_blueprint.login'))
