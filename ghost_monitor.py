import pandas as pd
import joblib
from scapy.all import sniff, IP
import psutil
import os
import time

INTERFACE = "en0"        
MODEL_FILE = "ghost_model.pkl"
LAST_ALERT_TIME = 0
ALERT_COOLDOWN = 10     

WHITELIST_APPS = ["Code Helper (Plugin)", "vscode", "Spotify", "Safari", "Google Chrome"]


if os.path.exists(MODEL_FILE):
    model = joblib.load(MODEL_FILE)
  
else:
    print(f"Eroare: Nu am găsit {MODEL_FILE}. Rulează ghost_brain.py mai întâi.")
    exit()

def send_macos_notification(ip, proc):
    title = " GHOST ALERT"
    message = f"Anomalie detectata!\nAplicatie: {proc}\nIP: {ip}"
    os.system(f"osascript -e 'display notification \"{message}\" with title \"{title}\" sound name \"Basso\"'")

def block_ip_macos(ip):
   
    print(f" Execut procedura de blocare pentru: {ip}")
    
    rule = f"block drop out quick to {ip}"
    os.system(f'(sudo pfctl -sr 2>/dev/null; echo "{rule}") | sudo pfctl -f - 2>/dev/null')
    os.system("sudo pfctl -e > /dev/null 2>&1")
    
    print(f"IP-ul {ip} a fost blocat în Firewall-ul sistemului.")
    print(" Verifica lista de blocari cu: sudo pfctl -sr")

def get_process_info(target_ip):
    for conn in psutil.net_connections(kind='inet'):
        if conn.raddr and conn.raddr.ip == target_ip:
            try:
                proc = psutil.Process(conn.pid)
                return proc.name(), conn.pid
            except: pass
    return "Sistem/Necunoscut", None

def monitor_packet(packet):
    global LAST_ALERT_TIME
    if packet.haslayer(IP):
        proto = packet[IP].proto
        size = len(packet)
        dst_ip = packet[IP].dst

        
        current_feature = pd.DataFrame([[proto, size]], columns=['proto', 'size'])
        prediction = model.predict(current_feature)

        
        if prediction[0] == -1:
            proc_name, pid = get_process_info(dst_ip)
            
            
            if proc_name in WHITELIST_APPS:
                return

            current_time = time.time()
            if current_time - LAST_ALERT_TIME > ALERT_COOLDOWN:
                print(f"\n ANOMALIE DETECTATĂ!")
                print(f" Destinatie: {dst_ip}")
                print(f" Aplicatie: {proc_name} (PID: {pid})")
                print(f" Marime: {size} bytes")
                
                
                send_macos_notification(dst_ip, proc_name)
                
               
                raspuns = input(f" Vrei să blochezi conexiunea catre {dst_ip}? (y/n): ")
                if raspuns.lower() == 'y':
                    block_ip_macos(dst_ip)
                
                LAST_ALERT_TIME = current_time

# --- PORNIRE ---
print("\n" + "="*45)
print(" THE NETWORK GHOST IS WATCHING...")
print(f"Interfata: {INTERFACE} |  Firewall: macOS PF")
print("="*45 + "\n")

try:
    sniff(iface=INTERFACE, prn=monitor_packet, store=0)
except KeyboardInterrupt:
    print("\n Ghost se oprește. Noapte buna, Iulia!")