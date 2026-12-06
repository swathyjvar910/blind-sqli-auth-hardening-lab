# Authentication Testing & Hardening Observations

**Target Lab:** Localhost only (`http://127.0.0.1:3000` vulnerable vs. `http://127.0.0.1:3001` patched)  
**Tooling:** Browser & Burp Suite (Proxy / Repeater)

## 1. Vulnerable App Observations (`:3000`)
* **Username Enumeration via Error Messages:** Submitting a non-existent user (such as `nobody_lab`) with a wrong password returned a distinct message (`User does not exist.`), whereas an existing user (such as `alice_lab`) with a wrong password returned a different response (`Invalid password for existing user.`). This allows an attacker to confirm valid usernames before guessing passwords.
* **Missing Rate Limiting / Lockout:** Repeated failed login attempts against `alice_lab` were accepted without throttling or account lockouts, allowing brute-force/password-guessing traffic to continue unchecked (logged as 7 failed attempts from `127.0.0.1` in `vulnerable-app/access.log`).
![img_2.png](img_2.png)
![img_3.png](img_3.png)

## 2. Patched App Verification (`:3001`)
* **Uniform Error Responses:** Retesting `/login` on `http://127.0.0.1:3001` with both non-existent and existing usernames using an incorrect password returned the same `401` response (`"Invalid username or password."`), removing the enumeration signal.
* **Password Hashing & Temporary Lockout:** Passwords are verified with `bcrypt.compare()` against salted hashes in `auth_lab_db.users`, and repeated failed attempts increment `failed_attempts` and trigger a temporary lockout (`429` status and `account_locked` log event).
![Screenshot 2026-12-06 100014.png](Screenshot%202026-12-06%20100014.png)
![Screenshot 2026-12-06 102933.png](Screenshot%202026-12-06%20102933.png)