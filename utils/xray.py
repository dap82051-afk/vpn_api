import json
import subprocess
import os

XRAY_CONFIG_PATH = "/usr/local/etc/xray/config.json"

def generate_user_config(user_uuid: str) -> str:
    return f"vless://{user_uuid}@vpn4friends.duckdns.org:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=uPgu3CJVJkpEZAHE_642cuJQvLOjgLYi49SFvqTvrWU&type=tcp&headerType=none#MyVPN"

def add_client_to_xray(uuid: str):
    try:
        with open(XRAY_CONFIG_PATH, "r") as f:
            config = json.load(f)
        added = False
        for inbound in config.get("inbounds", []):
            if inbound.get("protocol") == "vless":
                clients = inbound.get("settings", {}).get("clients", [])
                if not any(c.get("id") == uuid for c in clients):
                    clients.append({"id": uuid, "flow": "xtls-rprx-vision"})
                    inbound["settings"]["clients"] = clients
                    added = True
                    break
        if not added:
            raise Exception("Не найден inbound с протоколом vless")
        with open(XRAY_CONFIG_PATH, "w") as f:
            json.dump(config, f, indent=2)
    except Exception as e:
        raise Exception(f"Ошибка добавления клиента в Xray: {str(e)}")

def reload_xray():
    try:
        subprocess.run(["systemctl", "restart", "xray"], check=True, capture_output=True)
    except subprocess.CalledProcessError as e:
        raise Exception(f"Ошибка перезапуска Xray: {e.stderr.decode()}")

def remove_client_from_xray(uuid: str):
    try:
        with open(XRAY_CONFIG_PATH, "r") as f:
            config = json.load(f)
        for inbound in config.get("inbounds", []):
            if inbound.get("protocol") == "vless":
                clients = inbound.get("settings", {}).get("clients", [])
                clients = [c for c in clients if c.get("id") != uuid]
                inbound["settings"]["clients"] = clients
                break
        with open(XRAY_CONFIG_PATH, "w") as f:
            json.dump(config, f, indent=2)
    except Exception as e:
        raise Exception(f"Ошибка удаления клиента из Xray: {str(e)}")
