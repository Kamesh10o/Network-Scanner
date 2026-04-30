from flask import Flask, render_template, request, redirect, session, send_file
import sqlite3
import requests
import socket


def shodan_scan(ip):
    url = f"https://api.shodan.io/shodan/host/{ip}?key={API_KEY}"

    try:
        response = requests.get(url, timeout=5)
    except:
        return []

    results = []

    if response.status_code == 200:
        data = response.json()

        for item in data.get("data", []):
            port = item.get("port")
            service = item.get("product", "unknown")

            risk = "low"
            if port in [21, 23, 80]:
                risk = "medium"
            if port in [22, 3389]:
                risk = "high"

            results.append({
                "port": port,
                "service": service,
                "state": "open",
                "risk": risk,
                "explanation": "Detected using Shodan API"
            })

    return results

def local_scan(ip_base):
    import socket

    results = []

    ports = [53, 80, 443, 8080]

    for i in range(1, 20):   # LIMIT range (important)
        ip = f"{ip_base}.{i}"

        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)

                result = sock.connect_ex((ip, port))
                sock.close()

                print("Scanning:", ip, port, result)

                if result == 0:
                    state = "open"
                    risk = "medium"
                    explanation = "Open port detected"
                else:
                    state = "closed"
                    risk = "low"
                    explanation = "Closed port"

                results.append({
                    "ip": ip,
                    "port": port,
                    "service": "open" if result == 0 else "closed",
                    "state": state,
                    "risk": risk,
                    "explanation": explanation
                })

            except Exception as e:
                print("Error:", e)
                continue

    return results


import os

def scan_ip(ip):
    if ip.startswith(("192.", "10.", "172.")):
        if os.getenv("RENDER"):
            return [{
                "ip": ip,
                "port": "-",
                "service": "N/A",
                "state": "blocked",
                "risk": "low",
                "explanation": "Private IP scan disabled on cloud"
            }]
        else:
            parts = ip.split(".")
            ip_base = ".".join(parts[:3])
            return local_scan(ip_base)

    return shodan_scan(ip)



API_KEY = "pubq0Qs8dm7hOkNkkYyinqRXo2re4f49"
app = Flask(__name__)
app.secret_key = "secret123"


# DATABASE SETUP
conn = sqlite3.connect('scan.db', check_same_thread=False)
cursor = conn.cursor()

cursor.execute('''
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT,
    port INTEGER,
    service TEXT,
    risk TEXT
)
''')

# LOGIN
USERNAME = "admin"
PASSWORD = "1234"

@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        if request.form['username'] == USERNAME and request.form['password'] == PASSWORD:
            session['user'] = USERNAME
            return redirect('/dashboard')
    return render_template('login.html')


# AI EXPLANATION FUNCTION
def explain(port):
    if port == 21:
        return "FTP is not encrypted"
    elif port == 22:
        return "SSH brute force risk"
    elif port == 80:
        return "HTTP is not secure"
    else:
        return "Low risk"

# DASHBOARD
@app.route('/dashboard', methods=['GET', 'POST'])
def dashboard():
    if 'user' not in session:
        return redirect('/')

    results = []
    target = ""

    if request.method == "POST":
        target = request.form['target']
        print("Scanning target:", target)

        results = scan_ip(target)
        print("FINAL RESULTS:", results)

        # ✅ Save to DB
        for r in results:
            cursor.execute(
                "INSERT INTO scans (ip, port, service, risk) VALUES (?, ?, ?, ?)",
                (r.get("ip", target), r.get("port"), r.get("service"), r.get("risk"))
            )
        conn.commit()

        # ✅ CREATE REPORT FILE (FIXED)
        with open("final_report.txt", "w") as f:
            for r in results:
                f.write(f"IP: {r.get('ip', target)}\n")
                f.write(f"Port: {r.get('port')}\n")
                f.write(f"Service: {r.get('service')}\n")
                f.write(f"Risk: {r.get('risk')}\n")
                f.write(f"Explanation: {r.get('explanation')}\n")
                f.write("-"*30 + "\n")

    # ✅ Always fetch history
    cursor.execute("SELECT * FROM scans")
    history = cursor.fetchall()

    return render_template("index.html", results=results, history=history)


# DOWNLOAD REPORT
@app.route('/download')
def download():
    import os

    if not os.path.exists("final_report.txt"):
        return "⚠️ No report found. Scan first."

    return send_file("final_report.txt", as_attachment=True)


import os

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
