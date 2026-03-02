from scapy.all import sniff, IP
from scapy.error import Scapy_Exception
import pandas as pd
import time
import os
import glob
import stat
import sys


captured_data = []

def process_packet(packet):
    if packet.haslayer(IP):
        feature = {
            'timestamp': time.time(),
            'src_ip': packet[IP].src,
            'dst_ip': packet[IP].dst,
            'proto': packet[IP].proto,
            'size': len(packet)
        }
        captured_data.append(feature)
        print(f"[+] Înregistrat pachet #{len(captured_data)}")


TRAINING_LIMIT = 1000  # nr pachete  pentru antrenament
FILE_NAME = "network_traffic.csv"




def _show_bpf_info():
    paths = glob.glob('/dev/bpf*')
    if not paths:
        print("    (Nu am găsit dispozitive /dev/bpf* pe sistem)")
        return
    print("Dispozitive /dev/bpf disponibile si permisiuni:")
    for p in paths:
        try:
            st = os.stat(p)
            mode = stat.filemode(st.st_mode)
            print(f"  {p} -> {mode} (uid={st.st_uid}, gid={st.st_gid})")
        except Exception as e:
            print(f"  {p} -> nu am putut citi permisiunile: {e}")



try:
    sniff(iface="en0", prn=process_packet, count=TRAINING_LIMIT)
except Scapy_Exception as e:
    print("\n[!] Eroare Scapy: nu s-a putut deschide /dev/bpf*. Posibil motiv: permisiuni insuficiente.")
    print("Mesaj original:", e)
    print("\nSoluții rapide:")
    print("  1) Rulează scriptul cu privilegii root, de ex:")
    print(f"       sudo {sys.executable} \"{os.path.abspath(__file__)}\"")
    print("     (sau intra în folderul scriptului și rulează: sudo python3 ghost_sniffer.py)")
    print("  2) Dacă folosești un virtualenv, folosește 'sudo -E' pentru a păstra variabilele de mediu:")
    print(f"       sudo -E {sys.executable} \"{os.path.abspath(__file__)}\"")
    print("  3) Altfel, poți folosi tcpdump (cu sudo) pentru a captura pachete și a le analiza ulterior.")
    print("")
    _show_bpf_info()
    sys.exit(1)


df = pd.DataFrame(captured_data)
df.to_csv(FILE_NAME, index=False)
