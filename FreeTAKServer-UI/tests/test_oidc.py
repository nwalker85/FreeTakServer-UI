# -*- encoding: utf-8 -*-
"""
Unit tests for OIDC SSO (app/base/oidc.py).

These tests exercise wiring only -- route registration, config gating,
and login-template rendering. End-to-end token-exchange tests require a
real IdP and live in the integration suite.
"""

import os
import importlib

from app import create_app, db


def _fresh_app(env_overrides=None):
    """Build a Flask app with optional FTS_UI_OIDC_* env overrides applied
    before config.py is (re)imported."""
    saved = {}
    overrides = env_overrides or {}
    for k, v in overrides.items():
        saved[k] = os.environ.get(k)
        os.environ[k] = v
    try:
        import config as cfg_mod
        importlib.reload(cfg_mod)
        return create_app(cfg_mod.config_dict['Debug'])
    finally:
        for k, prev in saved.items():
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev


def _routes(app):
    return {str(rule): rule.endpoint for rule in app.url_map.iter_rules()}


def test_oidc_routes_registered_when_disabled():
    """/oidc/* routes always exist; with OIDC off they redirect to /login
    so deep-links don't 404."""
    app = _fresh_app()
    rules = _routes(app)
    assert '/oidc/login' in rules
    assert '/oidc/callback' in rules
    assert '/oidc/logout' in rules


def test_oidc_disabled_when_issuer_unset():
    app = _fresh_app()
    from app.base.oidc import is_enabled
    with app.app_context():
        assert is_enabled(app) is False
    with app.test_client() as c:
        resp = c.get('/oidc/login', follow_redirects=False)
        assert resp.status_code in (301, 302)
        assert '/login' in resp.headers.get('Location', '')


def test_oidc_enabled_with_env_vars():
    app = _fresh_app({
        'FTS_UI_OIDC_ISSUER': 'https://auth.example.com',
        'FTS_UI_OIDC_CLIENT_ID': 'fts-ui',
    })
    from app.base.oidc import is_enabled, oauth
    assert is_enabled(app) is True
    assert getattr(oauth, 'fts_oidc', None) is not None


def test_login_template_shows_sso_button_when_enabled():
    app = _fresh_app({
        'FTS_UI_OIDC_ISSUER': 'https://auth.example.com',
        'FTS_UI_OIDC_CLIENT_ID': 'fts-ui',
    })
    with app.app_context():
        db.session.close()
        db.drop_all()
        db.create_all()
    with app.test_client() as c:
        resp = c.get('/login')
        body = resp.get_data(as_text=True)
        assert 'Sign in with SSO' in body
        assert '/oidc/login' in body
        # Local password form still rendered (default OIDC_ONLY=false).
        assert 'name="username"' in body


def test_login_template_hides_password_when_oidc_only():
    app = _fresh_app({
        'FTS_UI_OIDC_ISSUER': 'https://auth.example.com',
        'FTS_UI_OIDC_CLIENT_ID': 'fts-ui',
        'FTS_UI_OIDC_ONLY': 'true',
    })
    with app.app_context():
        db.session.close()
        db.drop_all()
        db.create_all()
    with app.test_client() as c:
        resp = c.get('/login')
        body = resp.get_data(as_text=True)
        assert 'Sign in with SSO' in body
        assert 'name="username"' not in body


def test_resolve_uid_truncates_to_column_width():
    """OIDC sub claims can exceed User.uid's 25-char column."""
    app = _fresh_app({
        'FTS_UI_OIDC_ISSUER': 'https://auth.example.com',
        'FTS_UI_OIDC_CLIENT_ID': 'fts-ui',
    })
    from app.base.oidc import _resolve_uid
    long_sub = 'a' * 40
    with app.app_context():
        uid = _resolve_uid({'sub': long_sub})
        assert len(uid) <= 25
        assert uid == long_sub[-25:]
        # preferred_username wins over sub.
        uid = _resolve_uid({'sub': long_sub, 'preferred_username': 'alice'})
        assert uid == 'alice'
