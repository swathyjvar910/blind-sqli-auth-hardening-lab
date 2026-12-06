# Boolean-Based vs. Time-Based Blind SQL Injection

**Endpoint Tested:** `GET /user-check?username=...`  
**Environment:** Local MySQL (`auth_lab_db`), Express (`:3000` vulnerable / `:3001` patched), Burp Suite Repeater

## 1. Boolean-Based Blind SQLi (`:3000`)
* **How It Works:** Because `/user-check` only reports whether a matching account record exists rather than dumping raw columns, attackers inject conditional logic (`AND` / `OR`) and SQL comment markers (`-- -` or `#`) to observe `exists: true` vs. `exists: false` flips.
* **Observed Behavior:**
  * Breaking out of the string literal without closing/commenting cleanly caused SQL syntax errors (`Query error`) or treated the entire input as a literal username when quotes/clauses didn't align.
  * Valid boolean conditions (`1=1` vs. `1=2`) changed the boolean outcome in the JSON response on the vulnerable query.
![Screenshot 2026-12-06 100141.png](Screenshot%202026-12-06%20100141.png)

## 2. Time-Based Blind SQLi (`:3000`)
* **How It Works:** When response text does not clearly distinguish true from false conditions, attackers use conditional time delays—such as `IF(1=1, SLEEP(3), 0)`—and measure response latency in milliseconds.
* **Observed Behavior:**
  * Payloads containing `IF(1=1, SLEEP(3), 0)#` caused ~3,000+ ms response times in Burp Repeater (`HIGH_RESPONSE_LATENCY` alerts in `log_analyzer.py`), whereas `IF(1=2, SLEEP(3), 0)#` returned immediately without the 3-second delay.
  * Even when `SLEEP(3)` executes, `SLEEP()` returns `0` in MySQL, so an `AND IF(1=1, SLEEP(3), 0)` clause still evaluates to `0` (`exists: false`) while exposing the condition through timing.
![img.png](img.png)
![img_1.png](img_1.png)

## 3. Patched App Verification (`:3001`)
* **Parameterized Queries:** Replacing string concatenation with `pool.execute('SELECT id FROM users WHERE username = ? LIMIT 1', [username])` caused payloads like `alice_lab' AND IF(1=1,SLEEP(3),0)#` to be treated as plain string values (`exists: false`) with fast response times and zero `HIGH_RESPONSE_LATENCY` alerts in `patched-app/access.log`.
* **Detection Visibility:** `detection-rules/log_analyzer.py` still flagged SQLi-like patterns (`SQL_COMMENT_SEQUENCE`, `T1190`) in the request logs, demonstrating how application hardening prevents exploitation while logging preserves SOC detection visibility.
![Screenshot 2026-12-06 100300.png](Screenshot%202026-12-06%20100300.png)
![Screenshot 2026-12-06 100317.png](Screenshot%202026-12-06%20100317.png)
![img_4.png](img_4.png)