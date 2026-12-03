# data/

Dados locais (CSVs, PCAPs). O conteúdo fica fora do Git; só este README é versionado.

- `pcap/`: PCAPs lidos pelo Suricata (IDS 14).
- `suricata/<nome-do-pcap>/`: saída do Suricata (`eve.json`, alertas, cobertura 80/20).
- `suricata/regras/`: tarball do ET Open usado, para reinstalar as mesmas regras.

Tasks relacionadas: IDS 5, 14, 31.
