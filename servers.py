import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import numpy as np

# Set style
sns.set(style="whitegrid")

# Load parquet file
df = pd.read_parquet('files/servers5.parquet')

# Convert numeric fields
df['timestamp'] = pd.to_numeric(df['timestamp'], errors='coerce')
df['up_bytes'] = pd.to_numeric(df['up_bytes'], errors='coerce')
df['down_bytes'] = pd.to_numeric(df['down_bytes'], errors='coerce')

# CORPORATE SERVERS (update with your actual IPs)
corporate_servers = ['200.0.0.11', '200.0.0.12']

# === 1. Unique Clients and Servers ===
unique_clients = df[~df['src_ip'].isin(corporate_servers)]['src_ip'].nunique()
unique_servers = df[df['dst_ip'].isin(corporate_servers)]['dst_ip'].nunique()

plt.figure()
plt.bar(['External Clients', 'Corporate Servers'], [unique_clients, unique_servers], color=['skyblue', 'salmon'])
plt.title('Number of Unique Clients and Servers')
plt.ylabel('Count')
plt.tight_layout()
plt.savefig('unique_clients_servers.png')

# === 2. Bytes Sent / Received and Ratios ===
results = []
for server in corporate_servers:
    up = df[df['src_ip'] == server]['up_bytes'].sum()
    down = df[df['dst_ip'] == server]['down_bytes'].sum()
    ratio = up / down if down > 0 else 0
    results.append({
        'Server': server,
        'Bytes Up': up,
        'Bytes Down': down,
        'Ratio': ratio
    })

df_bytes = pd.DataFrame(results)
df_melted = df_bytes.melt(id_vars='Server', value_vars=['Bytes Up', 'Bytes Down'], var_name='Type', value_name='Bytes')

plt.figure()
sns.barplot(data=df_melted, x='Server', y='Bytes', hue='Type')
plt.title('Bytes Sent and Received per Server (Bytes)')
plt.tight_layout()
plt.savefig('bytes_up_down.png')

# === 3. Flow Counts Per Client (Top 10) ===
df_flows = df[~df['src_ip'].isin(corporate_servers) & df['dst_ip'].isin(corporate_servers)]
top_clients = df_flows['src_ip'].value_counts().head(10).reset_index()
top_clients.columns = ['src_ip', 'total_flows']

plt.figure()
sns.barplot(data=top_clients, x='src_ip', y='total_flows', palette='viridis')
plt.title('Top 10 Clients by Number of Flows')
plt.ylabel('Number of Flows')
plt.xlabel('Client IP')
plt.xticks(rotation=45)
plt.tight_layout()
plt.savefig('top_clients_flows.png')

# === 4. Duration and Average Interval of Connections ===
df_sorted = df.sort_values('timestamp')
df_sorted['interval'] = df_sorted['timestamp'].diff()
intervals = df_sorted['interval'].dropna()

min_interval = intervals.min()
max_interval = intervals.max()
mean_interval = intervals.mean()
median_interval = intervals.median()

plt.figure()
sns.histplot(intervals, bins=100, kde=True, color='dodgerblue')
plt.title('Distribution of Flow Intervals')
plt.xlabel('Interval (seconds)')
plt.ylabel('Frequency')
plt.tight_layout()
plt.savefig('interval_distribution.png')

# === Print Stats Summary ===
print("\n=== Report Summary ===")
print(f"Unique External Clients: {unique_clients}")
print(f"Unique Corporate Servers: {unique_servers}")
print("\nBytes Up/Down per Server (in Bytes):")
print(df_bytes[['Server', 'Bytes Up', 'Bytes Down', 'Ratio']])
print("\nTop 10 Clients by Flow Count:")
print(top_clients)
print("\nConnection Intervals:")
print(f"- Time Range: {df['timestamp'].min():.2f}s to {df['timestamp'].max():.2f}s")
print(f"- Total Intervals: {len(intervals)}")
print(f"- Min Interval: {min_interval:.2f}s")
print(f"- Max Interval: {max_interval:.2f}s")
print(f"- Mean Interval: {mean_interval:.2f}s")
print(f"- Median Interval: {median_interval:.2f}s")

print("\n🎯 Visualizations saved as:")
print(" - unique_clients_servers.png")
print(" - bytes_up_down.png")
print(" - top_clients_flows.png")
print(" - interval_distribution.png")

# 1. Detailed bytes stats per server (per flow)
for server in corporate_servers:
    flows_up = df[df['src_ip'] == server]['up_bytes']
    flows_down = df[df['dst_ip'] == server]['down_bytes']
    print(f"\nDetailed byte stats for server {server}:")
    print(f"  Up bytes - mean: {flows_up.mean():.2f}, median: {flows_up.median():.2f}, max: {flows_up.max()}, min: {flows_up.min()}")
    print(f"  Down bytes - mean: {flows_down.mean():.2f}, median: {flows_down.median():.2f}, max: {flows_down.max()}, min: {flows_down.min()}")

# 3. Protocol distribution per server
for server in corporate_servers:
    proto_counts = df[(df['src_ip'] == server) | (df['dst_ip'] == server)]['proto'].value_counts()
    print(f"\nProtocol distribution for server {server}:")
    print(proto_counts)

# 4. Top ports used per server
for server in corporate_servers:
    ports_src = df[df['src_ip'] == server]['port'].value_counts().head(5)
    ports_dst = df[df['dst_ip'] == server]['port'].value_counts().head(5)
    print(f"\nTop 5 source ports for server {server}:")
    print(ports_src)
    print(f"\nTop 5 destination ports for server {server}:")
    print(ports_dst)

# 5. Connection intervals per server (median)
for server in corporate_servers:
    times = df[(df['src_ip'] == server) | (df['dst_ip'] == server)].sort_values('timestamp')['timestamp']
    intervals_server = times.diff().dropna()
    print(f"\nConnection intervals for server {server}:")
    print(f"  Median interval: {intervals_server.median():.2f}s, Mean interval: {intervals_server.mean():.2f}s, Max interval: {intervals_server.max():.2f}s")

# 6. Plot time series of bytes over time per server (optional)
import matplotlib.dates as mdates

df['datetime'] = pd.to_datetime(df['timestamp'], unit='s', origin='unix')
for server in corporate_servers:
    df_server = df[(df['src_ip'] == server) | (df['dst_ip'] == server)].copy()
    df_server.set_index('datetime', inplace=True)
    df_server = df_server.resample('1H').sum()  # aggregate per hour

    plt.figure(figsize=(10,5))
    plt.plot(df_server.index, df_server['up_bytes'], label='Up bytes')
    plt.plot(df_server.index, df_server['down_bytes'], label='Down bytes')
    plt.title(f'Hourly bytes transfer for server {server}')
    plt.xlabel('Time')
    plt.ylabel('Bytes')
    plt.legend()
    plt.tight_layout()
    plt.savefig(f'bytes_time_series_{server.replace(".","_")}.png')