import pandas as pd
import numpy as np
import ipaddress
import geoip2.database

# -----------------------------
# Carregamento das bases GeoIP
# -----------------------------
geoCC = geoip2.database.Reader('files/GeoLite2-Country.mmdb')
geoASN = geoip2.database.Reader('files/GeoLite2-ASN.mmdb')

# Verifica se IP é privado
def is_private(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except:
        return False

# Retorna o país de um IP
def get_country(ip):
    try:
        if is_private(ip):
            return "Private"
        return str(geoCC.country(ip).country.iso_code)
    except:
        return "Unknown"

# Retorna a organização ASN de um IP
def get_asn(ip):
    try:
        if is_private(ip):
            return "Private"
        return str(geoASN.asn(ip).autonomous_system_organization)
    except:
        return "Unknown"

# -----------------------------
# Lista de ficheiros
# -----------------------------
files = {
    "data": "files/data5.parquet",
    "test": "files/test5.parquet",
    "server": "files/servers5.parquet"
}

for name, file in files.items():
    print(f"\n🔍 Processando {name.upper()}...")

    df = pd.read_parquet(file)

    # Enriquecer dados
    df['src_internal'] = df['src_ip'].apply(is_private)
    df['dst_internal'] = df['dst_ip'].apply(is_private)
    df['dst_country'] = df['dst_ip'].apply(get_country)

    # Calcular intervalo de tempo
    df = df.sort_values(by=['src_ip', 'timestamp'])
    df['prev_timestamp'] = df.groupby('src_ip')['timestamp'].shift(1)
    df['interval'] = df['timestamp'] - df['prev_timestamp']

    # Apenas IPs internos como origem para data/test
    if name != 'server':
        df = df[df['src_internal'] == True]

    # Estatísticas por IP
    stats = df.groupby('src_ip').agg(
        total_flows=('timestamp', 'count'),
        internal_flows=('dst_internal', lambda x: x.sum()),
        external_flows=('dst_internal', lambda x: (~x).sum()),
        total_upload=('up_bytes', 'sum'),
        total_download=('down_bytes', 'sum'),
        mean_upload=('up_bytes', 'mean'),
        mean_download=('down_bytes', 'mean'),
        max_upload=('up_bytes', 'max'),
        max_download=('down_bytes', 'max'),
        min_upload=('up_bytes', 'min'),
        min_download=('down_bytes', 'min'),
        std_upload=('up_bytes', 'std'),
        std_download=('down_bytes', 'std'),
        var_upload=('up_bytes', 'var'),
        var_download=('down_bytes', 'var'),
        median_upload=('up_bytes', 'median'),
        median_download=('down_bytes', 'median'),
        unique_dst_ips=('dst_ip', 'nunique'),
        unique_dst_ports=('port', 'nunique'),
        unique_dst_countries=('dst_country', 'nunique')
    )

    # Rácio upload/download
    stats['upload_download_ratio'] = stats['total_upload'] / stats['total_download'].replace(0, np.nan)

    # Intervalo entre fluxos
    interval_stats = df.groupby('src_ip')['interval'].agg(
        avg_interval='mean',
        std_interval='std',
        min_interval='min',
        max_interval='max'
    )

    # Protocolos usados
    proto_counts = df.groupby(['src_ip', 'proto']).size().unstack(fill_value=0)
    proto_counts.columns = [f"proto_{p}" for p in proto_counts.columns]

    # Juntar tudo
    stats = stats.join(interval_stats)
    stats = stats.join(proto_counts)

    # -----------------------------
    # Se for data ou test: adiciona cc/org
    # -----------------------------
    if name in ["data", "test"]:
        # Adiciona colunas de país e ASN
        df['dst_cc'] = df['dst_ip'].apply(get_country)
        df['dst_org'] = df['dst_ip'].apply(get_asn)

        # Agrupar listas únicas por IP de origem
        cc_stats = df.groupby('src_ip')['dst_cc'].agg(
            lambda x: ','.join(sorted(set(str(v) for v in x.dropna())))
        ).rename("countries_contacted")

        org_stats = df.groupby('src_ip')['dst_org'].agg(
            lambda x: ','.join(sorted(set(str(v) for v in x.dropna())))
        ).rename("organizations_contacted")

        stats = stats.join(cc_stats)
        stats = stats.join(org_stats)

    # -----------------------------
    # Exportar CSV final
    # -----------------------------
    output_name = f"{name}_user_stats.csv"
    stats.to_csv(output_name)
    print(f"✅ Estatísticas salvas em: {output_name}")