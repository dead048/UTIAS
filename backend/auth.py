import os
import secrets
import smtplib
import ssl
from email.message import EmailMessage

import jwt
import pyotp
from fastapi import APIRouter, Depends, Request, Response

from .db import (
    Org,
    Role,
    Session,
    Token,
    User,
    cipher,
    demo,
    digest,
    fail,
    hasher,
    log,
    notify,
    now,
    secret,
)

api = APIRouter(prefix="/api/auth", tags=["Authentication"])
secure = os.getenv("SECURE_COOKIES", "0" if demo else "1") == "1"


def session():
    with Session() as s:
        yield s


DB = Depends(session)


def role(s, u):
    return s.query(Role).filter_by(org=u.org, id=u.role).one()


def profile(s, u):
    r = role(s, u)
    org = s.get(Org, u.org)
    return dict(
        id=u.id,
        email=u.email,
        name=u.name,
        role=r.name,
        permissions=r.permissions,
        org=org.name,
        config=org.config,
        demo=demo,
        totp=bool(u.totp),
        must=bool(u.must),
    )


def allow(s, u, p):
    if p not in role(s, u).permissions:
        fail("Permission required: " + p, 403)


def sign(u, k, seconds, **extra):
    return jwt.encode(
        dict(sub=u.id, kind=k, version=u.version, exp=now() + seconds, **extra),
        secret,
        algorithm="HS256",
    )


def decode(s, t, k):
    try:
        claims = jwt.decode(t, secret, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        fail("Session expired", 401)
    u = s.get(User, claims["sub"])
    if not u or claims["kind"] != k or claims["version"] != u.version or not u.active:
        fail("Sign in again", 401)
    return u, claims


def issue(s, u, k, life, name=""):
    t = secrets.token_urlsafe(40)
    s.add(Token(org=u.org, user=u.id, kind=k, hash=digest(t), expires=now() + life, name=name))
    return t


def token(s, t, k):
    x = (
        s.query(Token)
        .filter_by(hash=digest(t), kind=k)
        .filter(Token.expires > now())
        .with_for_update()
        .first()
    )
    if not x:
        fail("Invalid or expired token", 401)
    u = s.get(User, x.user)
    if not u.active:
        fail("Account disabled", 403)
    return u, x


def current(req: Request, s=DB):
    h = req.headers.get("Authorization", "")
    if h.startswith("Bearer "):
        if req.url.path.startswith(
            (
                "/api/auth",
                "/api/users",
                "/api/keys",
                "/api/settings",
                "/api/roles",
                "/api/operations",
            )
        ):
            fail("Interactive sign-in required", 403)
        kind = "collector" if req.url.path.startswith("/api/telemetry/") else "key"
        u, _ = token(s, h[7:], kind)
    else:
        u, _ = decode(s, req.cookies.get("access", ""), "access")
    if u.must and req.url.path not in ["/api/auth/me", "/api/auth/password", "/api/auth/logout"]:
        fail("Change password first", 403)
    allow(s, u, "read")
    return u


ME = Depends(current)


def revoke(s, u):
    u.version += 1
    s.query(Token).filter_by(user=u.id).delete()


def password(p):
    if not isinstance(p, str) or not 12 <= len(p) <= 256:
        fail("Use 12–256 characters")
    return hasher.hash(p)


def valid(u, p):
    try:
        return hasher.verify(u.password, p)
    except Exception:
        return False


def cookies(s, u, res, remember, life=None):
    life = life or (2592000 if remember else 43200)
    for key, t, seconds in [
        ("access", sign(u, "access", 900), 900),
        ("refresh", issue(s, u, "refresh", life, str(remember)), life),
    ]:
        res.set_cookie(
            key,
            t,
            httponly=True,
            samesite="lax",
            secure=secure,
            max_age=seconds if remember else None,
            path="/" if key == "access" else "/api/auth",
        )
    s.commit()
    return profile(s, u)


def rejection(s, u, req):
    if u:
        u.fails += 1
        if u.fails >= s.get(Org, u.org).config["attempts"]:
            u.locked = now() + 900
            u.fails = 0
    org = u.org if u else s.query(Org).first().id
    log(s, org, u.email if u else "Unknown", "Login", "users", req=req, result="Failed")
    s.commit()
    fail("Invalid credentials or locked account", 401)


@api.post("/login")
@api.post("/verify-2fa")
def login(p: dict, req: Request, res: Response, s=DB):
    if p.get("challenge"):
        u, c = decode(s, p["challenge"], "challenge")
        if (
            u.locked > now()
            or not u.totp
            or not pyotp.TOTP(cipher.decrypt(u.totp.encode()).decode()).verify(
                str(p.get("code", ""))
            )
        ):
            rejection(s, u, req)
        remember = c["remember"]
    else:
        u = s.query(User).filter_by(email=str(p.get("email", "")).lower().strip()).first()
        if not u or not u.active or u.locked > now() or not valid(u, p.get("password", "")):
            rejection(s, u, req)
        remember = bool(p.get("remember"))
        if u.totp:
            return dict(challenge=sign(u, "challenge", 180, remember=remember))
    u.fails = 0
    u.last = now()
    log(s, u.org, u.email, "Login", "users", u.id, req)
    return cookies(s, u, res, remember)


@api.get("/mode")
def mode():
    return dict(demo=demo, preview=demo and os.getenv("PREVIEW") == "1")


@api.get("/me")
def me(s=DB, u=ME):
    return profile(s, u)


@api.post("/refresh")
def refresh(req: Request, res: Response, s=DB):
    u, x = token(s, req.cookies.get("refresh", ""), "refresh")
    s.delete(x)
    return cookies(s, u, res, x.name == "True", max(1, x.expires - now()))


@api.post("/logout")
def logout(req: Request, res: Response, s=DB):
    x = (
        s.query(Token)
        .filter_by(hash=digest(req.cookies.get("refresh", "")), kind="refresh")
        .first()
    )
    if x:
        u = s.get(User, x.user)
        s.delete(x)
        u.version += 1
        log(s, u.org, u.email, "Logout", req=req)
        s.commit()
    res.delete_cookie("refresh", path="/api/auth")
    res.delete_cookie("access")
    return {"ok": True}


def mail(address, subject, body, attachment=None):
    if not os.getenv("SMTP_HOST"):
        return False
    m = EmailMessage()
    m["Subject"] = subject
    m["From"] = os.environ["MAIL_FROM"]
    m["To"] = address
    m.set_content(body)
    if attachment:
        m.add_attachment(attachment, maintype="application", subtype="pdf", filename="UTIAS.pdf")
    with smtplib.SMTP_SSL(
        os.environ["SMTP_HOST"], 465, timeout=10, context=ssl.create_default_context()
    ) as client:
        if os.getenv("SMTP_USER"):
            client.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
        client.send_message(m)
    return True


@api.post("/forgot-password")
def forgot(p: dict, req: Request, s=DB):
    u = s.query(User).filter_by(email=str(p.get("email", "")).lower(), active=1).first()
    if u:
        t = issue(s, u, "reset", 900)
        notify(s, u.org, "Password reset requested", user=u.id)
        log(s, u.org, u.email, "Reset request", req=req)
        s.commit()
        if demo:
            return {"demoToken": t}
        try:
            mail(u.email, "UTIAS password reset", "Use this code within 15 minutes: " + t)
        except Exception:
            pass
    return {"ok": True}


@api.post("/reset-password")
def reset(p: dict, req: Request, s=DB):
    u, x = token(s, p.get("token", ""), "reset")
    u.password = password(p.get("password"))
    u.must = u.fails = u.locked = 0
    revoke(s, u)
    from .db import notify

    notify(s, u.org, "Your password has been reset", user=u.id)
    log(s, u.org, u.email, "Password reset", req=req)
    s.commit()
    return {"ok": True}


@api.post("/password")
def change(p: dict, req: Request, res: Response, s=DB, u=ME):
    if not valid(u, p.get("current")):
        fail("Incorrect current password")
    u.password = password(p.get("password"))
    u.must = 0
    revoke(s, u)
    log(s, u.org, u.email, "Password changed", req=req)
    return cookies(s, u, res, False)


@api.post("/totp")
def totp(p: dict, req: Request, s=DB, u=ME):
    if not valid(u, p.get("password")):
        fail("Incorrect password")
    if not p.get("code") and not u.totp:
        key = pyotp.random_base32()
        u.pending = cipher.encrypt(key.encode()).decode()
        s.commit()
        return {"key": key}
    key = u.totp or u.pending
    if not key or not pyotp.TOTP(cipher.decrypt(key.encode()).decode()).verify(str(p.get("code"))):
        fail("Invalid authenticator code")
    u.totp = None if u.totp else u.pending
    u.pending = None
    log(s, u.org, u.email, "Two-factor setting changed", req=req)
    s.commit()
    return {"ok": True}
