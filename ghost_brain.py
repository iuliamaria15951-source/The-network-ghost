import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib


print(" Incarcarea datelor pentru antrenament...")
df = pd.read_csv('network_traffic.csv')

X = df[['proto', 'size']]


model = IsolationForest(contamination=0.01, random_state=42)


print("Antrenez modelul 'The Network Ghost'...")
model.fit(X)


joblib.dump(model, 'ghost_model.pkl')

