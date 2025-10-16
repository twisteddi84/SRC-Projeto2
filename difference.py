import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from math import pi

# Carregar ficheiros
data_df = pd.read_csv("data_user_stats.csv", index_col=0)
test_df = pd.read_csv("test_user_stats.csv", index_col=0)

# Encontrar IPs comuns
common_ips = data_df.index.intersection(test_df.index)
data_common = data_df.loc[common_ips].sort_index()
test_common = test_df.loc[common_ips].sort_index()

# Remover colunas não numéricas
exclude_cols = ['dataset', 'possible_dns_exfil', 'periodic_behavior', 'countries_contacted', 'organizations_contacted']
data_numeric = data_common.drop(columns=exclude_cols, errors='ignore')
test_numeric = test_common.drop(columns=exclude_cols, errors='ignore')

# Garantir mesma ordem de colunas
test_numeric = test_numeric[data_numeric.columns]

# Calcular diferenças
diff = test_numeric - data_numeric
diff['anomaly_score'] = diff.abs().sum(axis=1)
diff_sorted = diff.sort_values('anomaly_score', ascending=False)

# Preparar dados para gráficos
data_common['dataset'] = 'benign'
test_common['dataset'] = 'test'
combined = pd.concat([data_common, test_common])
combined.reset_index(inplace=True)

melted = combined.melt(id_vars=['src_ip', 'dataset'], var_name='metric', value_name='value')

# Top 6 métricas mais diferentes
top_metrics = [col for col in diff.columns if col != 'anomaly_score']
top_metrics = pd.Series({col: diff[col].abs().mean() for col in top_metrics})
top_metrics = top_metrics.sort_values(ascending=False).head(6).index.tolist()

# Boxplots comparativos
for metric in top_metrics:
    plt.figure(figsize=(10, 6))
    sns.boxplot(data=melted[melted['metric'] == metric], x='dataset', y='value')
    plt.title(f'Comparação da métrica: {metric}')
    plt.grid(True)
    plt.tight_layout()
    plt.savefig(f'plot_{metric}.png')
    plt.close()

# Heatmap de diferenças
plt.figure(figsize=(12, 8))
sns.heatmap(diff.drop(columns='anomaly_score'), cmap="coolwarm", center=0, linewidths=0.5)
plt.title("📊 Heatmap de diferenças por IP e métrica")
plt.tight_layout()
plt.savefig("heatmap_diff.png")
plt.close()

# Histograma de anomaly scores
plt.figure(figsize=(10, 5))
sns.histplot(diff['anomaly_score'], bins=20, kde=True)
plt.title("📊 Distribuição dos Anomaly Scores")
plt.xlabel("Anomaly Score")
plt.ylabel("Número de IPs")
plt.grid(True)
plt.tight_layout()
plt.savefig("hist_anomaly_score.png")
plt.close()


# ----------------------------------
# NOVO: ANÁLISE DE PAÍSES/ORGS NOVOS
# ----------------------------------
def extract_unique_values(df, column):
    return set(
        v.strip()
        for values in df[column].dropna().astype(str)
        for v in values.split(",")
        if v.strip() and v.strip() != "Private"
    )

data_countries = extract_unique_values(data_df, "countries_contacted")
test_countries = extract_unique_values(test_df, "countries_contacted")
data_orgs = extract_unique_values(data_df, "organizations_contacted")
test_orgs = extract_unique_values(test_df, "organizations_contacted")

new_countries = sorted(test_countries - data_countries)
new_orgs = sorted(test_orgs - data_orgs)

print("\n🌍 Novos países encontrados no TEST e não no DATA:", new_countries)
print("🏢 Novas organizações encontradas no TEST e não no DATA:", new_orgs)

# ----------------------------------
# NOVO: DETECÇÃO DE POSSÍVEL C&C
# ----------------------------------
suspect_countries = set(new_countries)

def has_suspect_country(entry):
    if pd.isna(entry):
        return False
    return any(cc in entry for cc in suspect_countries)

test_df['cc_suspect'] = test_df['countries_contacted'].apply(has_suspect_country)
test_df['is_periodic'] = (test_df['avg_interval'] < 1000) & (test_df['std_interval'] < 1000)
test_df['high_upload_ratio'] = test_df['upload_download_ratio'] > 0.5

# Combinação de regras
# Soma booleana: conta quantos critérios são verdadeiros
test_df['c2_score'] = (
    test_df['cc_suspect'].astype(int) +
    test_df['is_periodic'].astype(int) +
    test_df['high_upload_ratio'].astype(int)
)

# Considera suspeito se cumpre pelo menos 2 dos 3 critérios
test_df['possible_c2'] = test_df['c2_score'] >= 2
suspected_c2_ips = test_df[test_df['possible_c2']].sort_values('upload_download_ratio', ascending=False)

# Exportar resultado
suspected_c2_ips.to_csv("suspected_c2_ips.csv")
print("🟢 IPs com países suspeitos:", test_df['cc_suspect'].sum())
print("🔄 IPs com comportamento periódico:", test_df['is_periodic'].sum())
print("📤 IPs com upload ratio alto:", test_df['high_upload_ratio'].sum())

print("\n🚨 IPs suspeitos de C&C exportados para: suspected_c2_ips.csv")
print(suspected_c2_ips[['upload_download_ratio', 'avg_interval', 'std_interval', 'countries_contacted']])



# ----------------------------------
# NOVO: DETECÇÃO DE POSSÍVEL INTERNAL BOTNET
# ----------------------------------

# Critério: poucos destinos, padrão periódico, e muitos pacotes UDP
test_df['bot_like'] = (
    (test_df['unique_dst_ips'] < 25) &
    (test_df['avg_interval'] < 5000) &
    (test_df.get('proto_udp', 0) > 10)
)

# Atualizar 'attack_type' com a tag 'botnet' se ainda não tiver
def append_botnet(row):
    if row['bot_like'] and 'botnet' not in row['attack_type']:
        return row['attack_type'] + ',botnet' if row['attack_type'] != 'normal' else 'botnet'
    return row['attack_type']

if 'attack_type' in test_df.columns:
    test_df['attack_type'] = test_df.apply(append_botnet, axis=1)
else:
    test_df['attack_type'] = test_df['bot_like'].apply(lambda x: 'botnet' if x else 'normal')

# Exportar resultado atualizado
print("🔎 IPs com poucos destinos:", (test_df['unique_dst_ips'] < 10).sum())
print("🔄 IPs com comportamento periódico:", test_df['is_periodic'].sum())
print("📡 IPs com muitos pacotes UDP:", (test_df.get('proto_udp', 0) > 50).sum())
test_df.to_csv("test_user_stats_tagged.csv")
print("✅ Internal botnet detection completa. IPs marcados com 'botnet' em attack_type.")
print(test_df[test_df['bot_like']][['unique_dst_ips', 'proto_udp', 'avg_interval', 'std_interval', 'attack_type']])