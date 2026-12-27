import json, os, time, urllib.parse, urllib.request
KC = "http://keycloak.lab.local:8080"
SECRET = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "revoker.json")))["secret"]

def call(path, token=None, form=None, method=None):
    data = None if form is None else urllib.parse.urlencode(form).encode()
    req = urllib.request.Request(KC + path, data, {"Authorization": "Bearer " + token} if token else {}, method=method)
    text = urllib.request.urlopen(req, timeout=20).read()
    return json.loads(text) if text else None

def run():
    token = call("/realms/lab-realm/protocol/openid-connect/token", form={
        "grant_type": "client_credentials", "client_id": "session-revoker", "client_secret": SECRET})["access_token"]
    users = "/admin/realms/lab-realm/users"
    for user in call(users + "?max=1000", token):
        if not user["enabled"]:
            sessions = call(f"{users}/{user['id']}/sessions", token)
            if sessions:
                call(f"{users}/{user['id']}/logout", token, method="POST")
                print(f"LEAVER {user['username']}: account disabled, {len(sessions)} session(s) revoked", flush=True)

print("Session revoker started, checking every 30 seconds", flush=True)
while True:
    try:
        run()
    except Exception as error:
        print("Will retry:", error, flush=True)
    time.sleep(30)
