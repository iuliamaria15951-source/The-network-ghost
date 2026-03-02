import customtkinter as ctk
import pandas as pd
import joblib
from scapy.all import sniff, IP
import psutil
import os
import threading
import time
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

# Configurare aspect
ctk.set_appearance_mode("dark")

class GhostDashboard(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("🛡️ The Network Ghost - AI Dashboard")
        self.geometry("1100x700")
        
        # Date pentru grafic
        self.model = joblib.load('ghost_model.pkl')
        self.stats = {"Normal": 0, "Anomalii": 0}
        self.times = []
        self.anomaly_count_history = []
        
        # Layout
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # --- Sidebar ---
        self.sidebar = ctk.CTkFrame(self, width=200, corner_radius=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        
        ctk.CTkLabel(self.sidebar, text="GHOST MONITOR", font=("Arial", 20, "bold")).pack(pady=20)
        
        self.lbl_normal = ctk.CTkLabel(self.sidebar, text="Pachete OK: 0", text_color="gray")
        self.lbl_normal.pack(pady=5)
        
        self.lbl_anomalies = ctk.CTkLabel(self.sidebar, text="Anomalii: 0", text_color="#FF5555", font=("Arial", 14, "bold"))
        self.lbl_anomalies.pack(pady=5)

        ctk.CTkButton(self.sidebar, text="Reset Firewall", command=self.clear_firewall).pack(pady=20, padx=10)

        # --- Main Area ---
        self.main_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.main_frame.grid(row=0, column=1, padx=20, pady=20, sticky="nsew")
        self.main_frame.grid_columnconfigure(0, weight=1)
        self.main_frame.grid_rowconfigure(0, weight=3) # Grafic
        self.main_frame.grid_rowconfigure(1, weight=1) # Log

        # Graficul
        self.fig, self.ax = plt.subplots(figsize=(5, 3), dpi=100)
        self.fig.patch.set_facecolor('#2B2B2B')
        self.ax.set_facecolor('#1E1E1E')
        self.ax.tick_params(colors='white')
        self.ax.set_title("Activitate Anomalii în Timp", color='white')
        
        self.canvas = FigureCanvasTkAgg(self.fig, master=self.main_frame)
        self.canvas.get_tk_widget().grid(row=0, column=0, sticky="nsew", pady=(0, 20))

        # Log Textbox
        self.log_box = ctk.CTkTextbox(self.main_frame, font=("Courier New", 12))
        self.log_box.grid(row=1, column=0, sticky="nsew")

        # Start Sniffing
        threading.Thread(target=self.start_sniffing, daemon=True).start()
        # Update Grafic la fiecare secundă
        self.update_ui()

    def clear_firewall(self):
        os.system("sudo pfctl -F all -f /etc/pf.conf")
        self.log_box.insert("end", "🧹 Firewall curățat!\n")

    def update_ui(self):
        # Actualizare label-uri
        self.lbl_normal.configure(text=f"Pachete OK: {self.stats['Normal']}")
        self.lbl_anomalies.configure(text=f"Anomalii: {self.stats['Anomalii']}")

        # Actualizare Grafic
        self.ax.clear()
        self.ax.set_facecolor('#1E1E1E')
        self.ax.plot(self.anomaly_count_history[-30:], color='#FF5555', linewidth=2) # Ultimele 30 secunde
        self.ax.set_title("Pulsul Anomaliilor (Real-time)", color='white')
        self.ax.grid(True, color='#444444')
        self.canvas.draw()


        self.anomaly_count_history.append(self.stats['Anomalii'])
        
        self.after(1000, self.update_ui)

    def start_sniffing(self):
        def process(p):
            if p.haslayer(IP):
                feat = pd.DataFrame([[p[IP].proto, len(p)]], columns=['proto', 'size'])
                prediction = self.model.predict(feat)[0]
                
                if prediction == -1:
                    self.stats['Anomalii'] += 1
                    dst = p[IP].dst
                    self.log_box.insert("end", f"🚨 [{time.strftime('%H:%M:%S')}] Anomalie către {dst}\n")
                    self.log_box.see("end")
                else:
                    self.stats['Normal'] += 1

        sniff(iface="en0", prn=process, store=0)

if __name__ == "__main__":
    app = GhostDashboard()
    app.mainloop()
