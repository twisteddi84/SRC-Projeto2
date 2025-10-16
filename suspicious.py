import pandas as pd
import numpy as np
import ipaddress

# Load the parquet file
df = pd.read_parquet('files/servers5.parquet')


# Corporate servers (replace with your actual list)
corporate_servers = ['200.0.0.11', '200.0.0.12']

# Filter flows where external client (src_ip not corporate) accesses corporate server (dst_ip corporate)
df_ext_to_corp = df[(~df['src_ip'].isin(corporate_servers)) & (df['dst_ip'].isin(corporate_servers))]

# 1. Top External Users by Number of Flows (possible abuse suspects)
top_external_clients = df_ext_to_corp['src_ip'].value_counts().head(20)
print("Top 20 External Clients by Number of Flows:")
print(top_external_clients)

# 2. Total Bytes Sent (up_bytes) and Received (down_bytes) per External Client
bytes_stats = df_ext_to_corp.groupby('src_ip').agg(
    total_up_bytes=pd.NamedAgg(column='up_bytes', aggfunc='sum'),
    total_down_bytes=pd.NamedAgg(column='down_bytes', aggfunc='sum'),
    flow_count=pd.NamedAgg(column='src_ip', aggfunc='count')
).sort_values(by='flow_count', ascending=False).head(20)

print("\nTop 20 External Clients by Traffic and Flow Count:")
print(bytes_stats)


# 4. Frequency of Connections: Calculate median interval between connections per client
print("\nConnection Intervals (median) per Top External Client:")

for client_ip in top_external_clients.index:
    client_times = df_ext_to_corp[df_ext_to_corp['src_ip'] == client_ip].sort_values('timestamp')['timestamp']
    intervals = client_times.diff().dropna()
    if len(intervals) > 0:
        median_interval = intervals.median()
        mean_interval = intervals.mean()
        print(f"Client {client_ip}: median interval {median_interval:.2f}s, mean interval {mean_interval:.2f}s")
    else:
        print(f"Client {client_ip}: only one connection recorded")

# 5. Optional: Flag suspicious clients (heuristic)
# E.g. clients with > 1000 flows OR median interval < 1s (high frequency) OR unusual ports

suspicious_clients = []

for client_ip, row in bytes_stats.iterrows():
    median_interval = None
    client_times = df_ext_to_corp[df_ext_to_corp['src_ip'] == client_ip].sort_values('timestamp')['timestamp']
    intervals = client_times.diff().dropna()
    if len(intervals) > 0:
        median_interval = intervals.median()
    
    top_ports = df_ext_to_corp[df_ext_to_corp['src_ip'] == client_ip]['port'].value_counts().head(3).index.tolist()
    
    # Define suspicious conditions:
    if (row['flow_count'] > 1000 or
        (median_interval is not None and median_interval < 1) or
        any(p not in [80, 443, 53, 25, 110, 995, 143, 993] for p in top_ports)):  # common public service ports
        suspicious_clients.append(client_ip)



import pandas as pd
import numpy as np

# Suponha que df está carregado com a coluna timestamp em centésimos de segundo desde 0h

# Identificar IPs externos (ajuste conforme rede interna)
internal_network_prefix = '10.'
external_ips = df[~df['src_ip'].str.startswith(internal_network_prefix)]['src_ip'].unique()
# Suponha que df já está carregado e contém a coluna 'timestamp' com os valores originais do dataset

def is_constant_interval(intervals, std_threshold=5):
    if len(intervals) < 3:
        return False
    std_interval = np.std(intervals)
    return std_interval <= std_threshold

# Supondo lista de IPs externos já identificados, por exemplo:
external_ips = df[~df['src_ip'].str.startswith('10.')]['src_ip'].unique()

suspected_ips = []

for ip in external_ips:
    ip_flows = df[df['src_ip'] == ip].sort_values(by='timestamp')
    timestamps = ip_flows['timestamp'].values
    intervals = np.diff(timestamps)
    if len(intervals) >= 10 and is_constant_interval(intervals):
        suspected_ips.append(ip)

print("IPs com requisições em intervalos constantes:")
for ip in suspected_ips:
    print(ip)

# Para os IPs específicos pedidos:
ips = ['176.223.2.25', '176.223.2.130', '176.223.2.37']

for ip in ips:
    ip_flows = df[df['src_ip'] == ip].sort_values(by='timestamp')
    timestamps = ip_flows['timestamp'].values
    intervals = np.diff(timestamps)
    
    print(f"\nIP: {ip}")
    print(f"Número de intervalos: {len(intervals)}")
    print(f"Todos os intervalos: {intervals[:30]}... (mostrando os primeiros 30)")
    print(f"Média dos intervalos: {np.mean(intervals):.2f} (unidade do dataset)")
    print(f"Mediana dos intervalos: {np.median(intervals):.2f} (unidade do dataset)")
    print(f"Desvio padrão dos intervalos: {np.std(intervals):.2f} (unidade do dataset)")


import numpy as np

# Lista para armazenar todas as diferenças de timestamps (intervalos) de todos os IPs
all_intervals = []

# Pega todos os IPs únicos do campo src_ip
all_ips = df['src_ip'].unique()

for ip in all_ips:
    ip_flows = df[df['src_ip'] == ip].sort_values(by='timestamp')
    timestamps = ip_flows['timestamp'].values
    
    # Calcula os intervalos entre timestamps consecutivos
    intervals = np.diff(timestamps)
    
    # Adiciona esses intervalos na lista geral, se houver algum
    if len(intervals) > 0:
        all_intervals.extend(intervals)

# Converte para numpy array para calcular estatísticas
all_intervals = np.array(all_intervals)

# Calcula a média de todos os intervalos coletados
mean_interval_all_ips = np.mean(all_intervals)

print(f"Média geral dos intervalos entre requisições (todos IPs): {mean_interval_all_ips:.2f} (unidade do dataset)")


import numpy as np
from datetime import datetime

# Tabela para manter IPs bloqueados (simulação)
blocked_ips = {}

def block_ip(ip, reason):
    timestamp = datetime.utcnow().isoformat()
    blocked_ips[ip] = {
        'timestamp': timestamp,
        'reason': reason
    }
    print(f"[{timestamp}] 🚫 IP BLOQUEADO: {ip} → {reason}")

def siem_rule_block_constant_requests(df, std_threshold=210, min_flows=1000, mean_interval_max=900):
    for ip in df['src_ip'].unique():
        ip_flows = df[df['src_ip'] == ip].sort_values(by='timestamp')
        timestamps = ip_flows['timestamp'].values
        intervals = np.diff(timestamps)

        if len(intervals) < min_flows:
            continue

        std_dev = np.std(intervals)
        mean_interval = np.mean(intervals)

        if std_dev < std_threshold and mean_interval < mean_interval_max:
            reason = (f"Intervalos recorrentes detectados: média = {mean_interval:.2f}, "
                      f"desvio padrão = {std_dev:.2f}, n = {len(intervals)}")
            block_ip(ip, reason)


# === CARREGAR DATASET ===
df = pd.read_parquet("files/servers5.parquet")

# Garantir ordenação por timestamp e tipo correto
if not np.issubdtype(df['timestamp'].dtype, np.number):
    df['timestamp'] = pd.to_numeric(df['timestamp'], errors='coerce')
df = df.dropna(subset=['timestamp'])
df = df.sort_values(by='timestamp')

# === APLICAR REGRA SIEM ===
siem_rule_block_constant_requests(df)

# === MOSTRAR IPs BLOQUEADOS ===
print("\n📌 IPs BLOQUEADOS:")
for ip, info in blocked_ips.items():
    print(f"🔒 {ip} → {info['reason']}")