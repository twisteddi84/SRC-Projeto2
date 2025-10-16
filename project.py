import pandas as pd
import geoip2.database
import socket
from ipaddress import ip_address, ip_network

data_df = pd.read_parquet("./files/data5.parquet")
test_df = pd.read_parquet("./files/test5.parquet")
servers_df = pd.read_parquet("./files/servers5.parquet")

country_reader = geoip2.database.Reader('./files/GeoLite2-Country.mmdb')
asn_reader = geoip2.database.Reader('./files/GeoLite2-ASN.mmdb')

def is_private(ip):
    try:
        return ip_address(ip).is_private
    except:
        return False

def get_country(ip):
    try:
        return country_reader.country(ip).country.iso_code
    except:
        return "Desconhecido"

def get_asn(ip):
    try:
        return asn_reader.asn(ip).autonomous_system_organization
    except:
        return "Desconhecido"

# baseline
def analisar_comportamento_normal(df):
    print("\n--- Análise do Comportamento Normal ---")
    ips_internos = set(df['src_ip'][df['src_ip'].apply(is_private)])
    print(f"Foram detetados {len(ips_internos)} dispositivos internos.")

    servidores_internos = df[df['dst_ip'].apply(is_private)]['dst_ip'].value_counts()
    print(f"\nServidores internos mais acedidos:\n{servidores_internos.head()}")

    # Tráfego externo
    trafego_externo = df[~df['dst_ip'].apply(is_private)].copy()
    trafego_externo['pais'] = trafego_externo['dst_ip'].apply(get_country)

    estatisticas_pais = trafego_externo.groupby('pais')[['up_bytes', 'down_bytes']].sum()
    print(f"\nTráfego por país:\n{estatisticas_pais}")


    udpF = df[df['proto'] == 'udp']
    print("\n--- Fluxos UDP ---")
    print(udpF.head())
    portas_udp = udpF['port'].unique()
    print("\nPortas UDP únicas utilizadas:")
    print(portas_udp)

    if 53 in portas_udp:
        print("Foi detetado tráfego DNS (porta UDP 53).")
    else:
        print("Não foi detetado tráfego DNS.")


    print("\n--- Top destinos de uploads via HTTPS (porta 443) ---")
    uploads_https = df[df['port'] == 443].groupby('dst_ip')['up_bytes'].sum().sort_values(ascending=False)
    print(uploads_https.head(10))


# Regras de deteção SIEM
def detetar_botnet(df):
    dns = df[(df['proto'] == 'udp') & (df['port'] == 53)]
    suspeitos = dns.groupby('src_ip').size()
    return suspeitos[suspeitos > 100].index.tolist()

def detetar_exfiltracao_dados(df):
    https = df[(df['port'] == 443) & (df['up_bytes'] > 1_000_000)]
    return https['src_ip'].unique().tolist()

def detetar_cnc_dns(df):
    dns = df[df['port'] == 53]
    destinos_raros = dns['dst_ip'].value_counts()[dns['dst_ip'].value_counts() < 5]
    cnc = dns[dns['dst_ip'].isin(destinos_raros.index)]
    return cnc['src_ip'].unique().tolist()

def detetar_utilizadores_externos_anomalos(df):
    contagem = df.groupby('src_ip').size()
    return contagem[contagem > 50].index.tolist()

# ----------------- Execução -----------------

# 1. Análise do dataset sem anomalias
analisar_comportamento_normal(data_df)

print("\n--- Testes às Regras SIEM ---")
botnets = detetar_botnet(test_df)
exfiltracoes = detetar_exfiltracao_dados(test_df)
cncs = detetar_cnc_dns(test_df)
externos_anomalos = detetar_utilizadores_externos_anomalos(servers_df)

print(f"\nIPs suspeitos de botnet: {botnets}")
print(f"IPs com possível exfiltração de dados: {exfiltracoes}")
print(f"IPs com possível C&C via DNS: {cncs}")
print(f"Utilizadores externos com comportamento anómalo: {externos_anomalos}")

print("\n--- Uploads via HTTPS (porta 443) para destinos públicos ---")
https_public = data_df[(data_df['port'] == 443) & (~data_df['dst_ip'].apply(is_private))]
uploads_publicos = https_public.groupby(['src_ip', 'dst_ip'])['up_bytes'].sum().sort_values(ascending=False)

if not uploads_publicos.empty:
    print("Foram detetados uploads para IPs públicos:")
    print(uploads_publicos.head(10))

#     # 3.1. DNS inversa para esses IPs
#     print("\n--- [Opcional] Resolução DNS inversa dos IPs públicos ---")
#     import dns.resolver
#     import dns.reversename
#     resolved_names = {}
#     for ip in uploads_publicos.reset_index()['dst_ip']:
#         try:
#             name = dns.reversename.from_address(ip)
#             addr = dns.resolver.resolve(name, 'PTR')
#             resolved_names[ip] = str(addr[0])
#         except Exception as e:
#             continue
#     for ip, hostname in resolved_names.items():
#         print(f"{ip} -> {hostname}")

# else:
#     print("✅ Nenhum upload significativo para IPs públicos foi detetado.")

print("\n--- Rácio Download/Upload (porta 443) por IP de origem ---")
a1 = data_df[data_df['port'] == 443].groupby('src_ip')['up_bytes'].sum()
a2 = data_df[data_df['port'] == 443].groupby('src_ip')['down_bytes'].sum()
ratio = a2 / a1.replace(0, pd.NA)
a3 = pd.DataFrame(ratio, columns=['ratio'])
a4 = pd.concat([a1, a2, a3], axis=1)
a4.columns = ['up_bytes', 'down_bytes', 'ratio']
avgRatio = ratio.mean()
stdRatio = ratio.std()

print("\nIPs com os rácios mais baixos (upload elevado):")
print(a4.sort_values(by='ratio').head(10))
print("\nIPs com os rácios mais altos (download elevado):")
print(a4.sort_values(by='ratio', ascending=False).head(10))
print(f"\nMédia global do rácio download/upload: {avgRatio:.2f}")
print(f"Desvio padrão do rácio: {stdRatio:.2f}")

print("\n--- Intervalo médio entre fluxos por IP (em centésimos de segundo) ---")
data_tmp = data_df.copy()
data_tmp['diff_timestamp'] = data_tmp.groupby('src_ip')['timestamp'].diff().fillna(0)
interFlowT = data_tmp.groupby('src_ip')['diff_timestamp'].mean().sort_values(ascending=False)
print("\nIPs com maior intervalo médio entre fluxos:")
print(interFlowT.head(10))
print("\nIPs com menor intervalo médio entre fluxos:")
print(interFlowT.tail(10))

print("\n--- Comparação entre dataset normal e amostra com anomalias ---")

ips_publicos_normais = set(data_df[~data_df['dst_ip'].apply(is_private)]['dst_ip'].unique())
ips_publicos_test = set(test_df[~test_df['dst_ip'].apply(is_private)]['dst_ip'].unique())
novos_destinos = ips_publicos_test - ips_publicos_normais
print(f"\nDestinos IP públicos novos na amostra suspeita (não vistos no dataset normal):")
for ip in list(novos_destinos)[:10]:
    try:
        nome = dns.reversename.from_address(ip)
        resposta = dns.resolver.resolve(nome, 'PTR')
        dominio = str(resposta[0])
    except:
        dominio = "Desconhecido"
    print(f"{ip} -> {dominio}")

asns_normais = set(data_df['dst_ip'].apply(get_asn))
asns_test = set(test_df['dst_ip'].apply(get_asn))
asns_novos = asns_test - asns_normais
print(f"\nASNs únicos novos observados no dataset suspeito:")
print([asn for asn in asns_novos if asn != "Desconhecido"])

print("\n--- Comparação do rácio download/upload entre normal e anómalo ---")
def calcular_ratio(df):
    a1 = df[df['port'] == 443].groupby('src_ip')['up_bytes'].sum()
    a2 = df[df['port'] == 443].groupby('src_ip')['down_bytes'].sum()
    ratio = a2 / a1.replace(0, pd.NA)
    return ratio

ratio_normal = calcular_ratio(data_df)
ratio_test = calcular_ratio(test_df)

media_normal = ratio_normal.mean()
media_test = ratio_test.mean()

print(f"Média do rácio download/upload (normal): {media_normal:.2f}")
print(f"Média do rácio download/upload (suspeito): {media_test:.2f}")

df_ratio_test = pd.DataFrame({'ratio': ratio_test})
df_ratio_test = df_ratio_test[df_ratio_test['ratio'] < 1]  # priorizar uploads altos
print("\nIPs com upload excessivo (rácio baixo) na amostra suspeita:")
print(df_ratio_test.sort_values(by='ratio').head(10))

uploads_test = test_df[(test_df['port'] == 443) & (~test_df['dst_ip'].apply(is_private))]
ips_novos_upload = set(uploads_test['dst_ip']) - ips_publicos_normais
print(f"\nIPs de destino de uploads via HTTPS que são novos em relação ao comportamento normal:")
print(list(ips_novos_upload)[:10])
