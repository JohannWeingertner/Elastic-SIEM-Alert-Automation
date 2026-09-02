import os
import requests
from dotenv import load_dotenv
from requests.auth import HTTPBasicAuth
import functions
load_dotenv()

elasticSearchURL = os.getenv('elasticSearchURL')
kibanaURL = os.getenv('kibanaURL')
elasticSearchUsername = os.getenv('elasticSearchUsername')
elasticSearchPassword = os.getenv('elasticSearchPassword')
apiKey = os.getenv('AI_API_KEY')

commands = [
    ["help", "Show this help message"],
    ["exit", "Exit the program"],
    ["show config", "Show loaded configuration"],
    ["show status", "Show Elasticsearch cluster health"],   
    ["show user", "Show current user information"],
]

def printCommandValues(items):
    for command, description in items:
        print(f"  {command} - {description}")


while True:
    userInput = input(">>")
    userInputLower = userInput.lower()

    match userInputLower:
        case 'exit':
            functions.clear_console()
            print("Exiting the program.")
            break

        case 'help':
            printCommandValues(commands)

        case 'show config':
            functions.showConfig()

        case 'show status':
            functions.showStatus()

        case 'show user':
            functions.showUser()

        case 'show alerts':
            alertData = functions.getAlerts("d027ec8e-ff56-4a56-bd7c-b574f85da9e1")
            #print(f"Hostname: {alertData['Hostname']}\n Image Name: {alertData['ImageName']}\n Process Args: {alertData['ProcessArgs']}\n PID: {alertData['PID']}\n Parent Name: {alertData['ParentName']}\n Parent PID: {alertData['ParentPID']}\n")

        case 'analyze alerts':
            try:
                functions.analyzeAlerts()
            except Exception as e:
                print(f"[main] analyzeAlerts crashed: {e}")

        case 'clear':
            functions.clear_console()

        case _:
            print(f"Unknown command: {userInput}. Type 'help' for a list of available commands.")
