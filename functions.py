import os
import time
import requests
from dotenv import load_dotenv
from requests.auth import HTTPBasicAuth
import json

load_dotenv()

elasticSearchURL = os.getenv('elasticSearchURL')
kibanaURL = os.getenv('kibanaURL')
elasticSearchUsername = os.getenv('elasticSearchUsername')
elasticSearchPassword = os.getenv('elasticSearchPassword')
apiKey = os.getenv('AI_API_KEY')

if elasticSearchUsername is None or elasticSearchPassword is None:
    raise ValueError("Missing environment variables. Please check your .env file.")

creds = HTTPBasicAuth(elasticSearchUsername, elasticSearchPassword)

test = str("")

def clear_console():
    if os.name == 'nt':
        os.system('cls')
    else:
        os.system('clear')  


def showConfig():
    print(f"ElasticSearch URL: {elasticSearchURL}")
    print(f"Kibana URL: {kibanaURL}")
    print(f"ElasticSearch Username: {elasticSearchUsername}")
    print(f"ElasticSearch Password: {elasticSearchPassword}")

def showStatus():
    r = requests.get(f"{elasticSearchURL}/_cat/health?v", auth=creds, timeout=5)
    print(r.text)

def showUser():
    r = requests.get(f"{elasticSearchURL}/_security/user/{elasticSearchUsername}", auth=creds, timeout=5)
    data = r.json()
    username = data["elastic"]["username"]
    roles = data["elastic"]["roles"]
    enabled = data["elastic"]["enabled"]
    print(f"Username: {username}\n Roles: {roles}\n Enabled: {enabled}")

def getAlerts(ruleid):
    QueryParameters = {"query": {"kql": {"query": f'kibana.alert.rule.rule_id: "{ruleid}" and kibana.alert.workflow_status: "open"'}}}
    r = requests.get(f"{elasticSearchURL}/.alerts-security.alerts-default/_search", json=QueryParameters, auth=creds, timeout=5)
    data = r.json()

    processArgs = data["hits"]["hits"][0]["_source"]["process"]["args"]
    parentName = data["hits"]["hits"][0]["_source"]["process"]["parent"]["name"]
    ppid = data["hits"]["hits"][0]["_source"]["process"]["parent"]["pid"]
    pid = data["hits"]["hits"][0]["_source"]["process"]["pid"]
    hostname = data["hits"]["hits"][0]["_source"]["winlog"]["computer_name"]
    imageName = data["hits"]["hits"][0]["_source"]["process"]["name"]

    alertData = {
        "Hostname": hostname,
        "ImageName": imageName,
        "ProcessArgs": processArgs,
        "PID": pid,
        "ParentName": parentName,
        "ParentPID": ppid
    }
    return alertData

    

def analyzeAlerts():
    alertData = getAlerts("d027ec8e-ff56-4a56-bd7c-b574f85da9e1")
    url = "https://openrouter.ai/api/v1/chat/completions"
    headers = {
        "Authorization": f"Bearer {apiKey}",
        "Content-Type": "application/json",
    }
    systemPrompt = f"""You are a SOC analyst. Analyze one alert. Output ONLY the template below. Nothing else.

    Rules:
    - Max 120 words total.
    - No mitigations, no playbooks, no "how common this is", no vendor/tool name-dropping unless the alert names them.
    - No repeated points. No filler adjectives (hallmark, frequently abused, high-risk classification).
    - Cite only facts present in the alert (process names, PIDs, command line, decoded payload, parent/child).
    - Decode -EncodedCommand / Base64 if present; state the decoded command in one line.
    - Severity is based on observed technique + payload effect, not on missing fields.
    - Verdict: True Positive only if the behavior is malicious or a real evasion technique with hostile or unexplained intent. Benign decoded payload + no other hostile indicators = False Positive (technique noted). Suspicious but incomplete = True Positive (Suspicious).

    Output exactly:

    Behavior: <one line: what happened, parent→child, key flags>
    Payload: <decoded or raw command; say benign/malicious/unknown>
    Vector: <one sentence: how this could be used, tied only to this event>
    Verdict: True Positive | True Positive (Suspicious) | False Positive

    The data is here: {alertData}
    """

    response = requests.post(
        url,
        headers=headers,
        json={
            "model": "nvidia/nemotron-3-ultra-550b-a55b:free",
            "messages": [
                {"role": "user", "content": systemPrompt
                
                }
            ],
        },
        timeout=60,
    )

    response.raise_for_status()
    data = response.json()

    answer = data["choices"][0]["message"]["content"]
    print(answer)
