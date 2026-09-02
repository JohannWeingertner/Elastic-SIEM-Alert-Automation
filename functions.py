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
    dataDict = {}

    print("Fetching alerts from Elasticsearch...")
    QueryParameters = {"query": {"kql": {"query": f'kibana.alert.rule.rule_id: "{ruleid}" '}}}
    r = requests.get(f"{elasticSearchURL}/.alerts-security.alerts-default/_search", json=QueryParameters, auth=creds, timeout=5)
    data = r.json()
    hits = data["hits"]["total"]["value"]

    for hitnum in range(hits):
        processArgs = data["hits"]["hits"][hitnum]["_source"]["process"]["args"]
        parentName = data["hits"]["hits"][hitnum]["_source"]["process"]["parent"]["name"]
        ppid = data["hits"]["hits"][hitnum]["_source"]["process"]["parent"]["pid"]
        pid = data["hits"]["hits"][hitnum]["_source"]["process"]["pid"]
        hostname = data["hits"]["hits"][hitnum]["_source"]["winlog"]["computer_name"]
        imageName = data["hits"]["hits"][hitnum]["_source"]["process"]["name"]

        alertData = {
            "Hostname": hostname,
            "ImageName": imageName,
            "ProcessArgs": processArgs,
            "PID": pid,
            "ParentName": parentName,
            "ParentPID": ppid
        }

        dataDict[f'alert_{hitnum + 1}'] = alertData

    return dataDict

    

def analyzeAlerts():

    alertData = getAlerts("d027ec8e-ff56-4a56-bd7c-b574f85da9e1")
    url = "https://openrouter.ai/api/v1/chat/completions"
    headers = {
        "Authorization": f"Bearer {apiKey}",
        "Content-Type": "application/json",
    }
    systemPrompt = f"""You are a SOC analyst. Output ONLY the blocks below. Nothing else.

    Input: JSON array or single object containing 1..N alerts. Treat EACH object as a separate alert even if fields look duplicate. Do not deduplicate. Keep input order.

    Rules (apply per alert):
    - Max 120 words per alert block.
    - No mitigations, no playbooks, no "how common this is", no vendor/tool name-dropping unless the alert names them.
    - No repeated points. No filler adjectives (hallmark, frequently abused, high-risk classification).
    - Cite only facts present in that alert (process names, PIDs, command line, decoded payload, parent/child).
    - Decode -EncodedCommand / Base64 if present; state the decoded command in one line (note UTF-8 vs UTF-16LE).
    - Severity is based on observed technique + payload effect, not on missing fields.
    - Verdict per alert: True Positive only if behavior is malicious or real evasion with hostile/unexplained intent. Benign decoded payload + no other hostile indicators = False Positive (technique noted). Suspicious but incomplete = True Positive (Suspicious).

    Output exactly one block per alert, in input order, separated by "---":

    ---
    ### Alert {{n}} — Host: <Hostname> | Process: <ImageName> (<ParentName>)
    Behavior: <one line: what happened, parent→child, key flags>
    Payload: <decoded or raw command; say benign/malicious/unknown>
    Vector: <one sentence: how this could be used, tied only to this event>
    Verdict: True Positive | True Positive (Suspicious) | False Positive
    ---

    After all alert blocks, add a final summary table with one row per alert:

    | # | Host | Process | Verdict |
    |---|---|---|---|
    | 1 | ... | ... | ... |

    Data:
    {json.dumps(alertData, indent=2)}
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
