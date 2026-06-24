from fastapi import APIRouter, Request, Depends, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlite3 import Connection
from datetime import datetime, timedelta
from utils.db import get_db
import os
import uuid

router = APIRouter(prefix="/admin", tags=["admin"])

ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin123")
admin_session = {}

def is_admin(request: Request) -> bool:
    session_id = request.cookies.get("admin_session")
    return session_id and session_id in admin_session

# === СТРАНИЦА ВХОДА ===
LOGIN_HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Админ-панель VPN</title>
    <style>
        body {{ font-family: Arial; max-width: 400px; margin: 50px auto; padding: 20px; }}
        input {{ width: 100%; padding: 10px; margin: 5px 0; }}
        button {{ padding: 10px 20px; background: #007bff; color: white; border: none; cursor: pointer; }}
        .error {{ color: red; }}
    </style>
</head>
<body>
    <h1>Вход в админ-панель</h1>
    {error_html}
    <form method="post">
        <input type="password" name="password" placeholder="Админ-пароль" required>
        <button type="submit">Войти</button>
    </form>
</body>
</html>
"""

@router.get("/login", response_class=HTMLResponse)
async def admin_login(request: Request):
    return LOGIN_HTML.format(error_html="")

@router.post("/login")
async def admin_login_post(request: Request, password: str = Form(...)):
    if password == ADMIN_PASSWORD:
        session_id = str(uuid.uuid4())
        admin_session[session_id] = True
        response = RedirectResponse(url="/admin/dashboard", status_code=303)
        response.set_cookie(key="admin_session", value=session_id, httponly=True)
        return response
    return HTMLResponse(content=LOGIN_HTML.format(error_html='<p class="error">Неверный пароль</p>'), status_code=401)

@router.get("/logout")
async def admin_logout(request: Request):
    session_id = request.cookies.get("admin_session")
    if session_id in admin_session:
        del admin_session[session_id]
    response = RedirectResponse(url="/admin/login")
    response.delete_cookie("admin_session")
    return response

# === ДАШБОРД ===
DASHBOARD_HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Админ-панель VPN</title>
    <style>
        body {{ font-family: Arial; margin: 20px; }}
        table {{ border-collapse: collapse; width: 100%; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background: #f4f4f4; }}
        .btn {{ padding: 5px 10px; margin: 2px; background: #007bff; color: white; text-decoration: none; border-radius: 3px; }}
        .btn-danger {{ background: #dc3545; }}
        .stats {{ display: flex; gap: 20px; margin-bottom: 20px; }}
        .stat-box {{ border: 1px solid #ddd; padding: 15px; border-radius: 5px; min-width: 120px; }}
        .stat-box .number {{ font-size: 24px; font-weight: bold; color: #007bff; }}
        .logout {{ float: right; }}
    </style>
</head>
<body>
    <h1>Админ-панель VPN <a href="/admin/logout" class="btn logout">Выйти</a></h1>
    
    <div class="stats">
        <div class="stat-box"><h3>Всего</h3><div class="number">{total}</div></div>
        <div class="stat-box"><h3>Активных</h3><div class="number">{active}</div></div>
        <div class="stat-box"><h3>Истекло</h3><div class="number">{expired}</div></div>
        <div class="stat-box"><h3>Бессрочных</h3><div class="number">{permanent}</div></div>
    </div>
    
    <h2>Список пользователей</h2>
    <table>
        <tr><th>ID</th><th>Имя</th><th>Email</th><th>Срок</th><th>Статус</th><th>Действия</th></tr>
        {rows}
    </table>
</body>
</html>
"""

@router.get("/dashboard", response_class=HTMLResponse)
async def admin_dashboard(request: Request):
    if not is_admin(request):
        return RedirectResponse(url="/admin/login")
    
    db = get_db()
    users = db.execute("SELECT id, name, email, expires_at, is_active FROM users ORDER BY id DESC").fetchall()
    db.close()
    
    total = len(users)
    active = 0
    expired = 0
    permanent = 0
    now = datetime.now()
    rows = ""
    
    for u in users:
        status = "активен" if u["is_active"] else "неактивен"
        if u["expires_at"]:
            try:
                exp = datetime.fromisoformat(u["expires_at"])
                if exp > now:
                    active += 1
                else:
                    expired += 1
                    status = "истекла"
            except:
                active += 1
        else:
            permanent += 1
            status = "бессрочно"
        
        expires = u["expires_at"][:10] if u["expires_at"] else "бессрочно"
        email = u["email"] or "—"
        
        rows += f"""
        <tr>
            <td>{u["id"]}</td>
            <td>{u["name"]}</td>
            <td>{email}</td>
            <td>{expires}</td>
            <td>{status}</td>
            <td>
                <a href="/admin/extend/{u["id"]}?days=30" class="btn">+30 дней</a>
                <a href="/admin/delete/{u["id"]}" class="btn btn-danger">Удалить</a>
            </td>
        </tr>
        """
    
    return HTMLResponse(content=DASHBOARD_HTML.format(
        total=total,
        active=active,
        expired=expired,
        permanent=permanent,
        rows=rows
    ))

@router.get("/extend/{user_id}")
async def admin_extend(request: Request, user_id: int, days: int = 30):
    if not is_admin(request):
        return RedirectResponse(url="/admin/login")
    
    db = get_db()
    user = db.execute("SELECT expires_at FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        db.close()
        return RedirectResponse(url="/admin/dashboard")
    
    now = datetime.now()
    if user["expires_at"]:
        try:
            current = datetime.fromisoformat(user["expires_at"])
            new_expires = (max(current, now) + timedelta(days=days)).isoformat()
        except:
            new_expires = (now + timedelta(days=days)).isoformat()
    else:
        new_expires = (now + timedelta(days=days)).isoformat()
    
    db.execute("UPDATE users SET expires_at = ? WHERE id = ?", (new_expires, user_id))
    db.commit()
    db.close()
    return RedirectResponse(url="/admin/dashboard")

@router.get("/delete/{user_id}")
async def admin_delete(request: Request, user_id: int):
    if not is_admin(request):
        return RedirectResponse(url="/admin/login")
    
    db = get_db()
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    db.close()
    return RedirectResponse(url="/admin/dashboard")
