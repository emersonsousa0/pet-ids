# ADR 003: Detecção em paralelo: Suricata (assinaturas) + modelo de ML (fluxos)

- **Status:** Proposto (hipótese, ainda não aceita)
- **Data:** 2026-11-30
- **Autores:** a preencher
- **Task:** IDS 15 (SCRUM-28)
- **Diagrama:** [docs/arquitetura-ids.md](../arquitetura-ids.md)

## Contexto

O projeto PET Segurança e ML precisa entregar um sistema de monitoramento com captura de logs, IDS e modelos de Machine Learning, além de um dashboard de visualização em tempo real. O time está dividido em duas frentes: captura de logs e integração do IDS com a rede, e modelos de ML, dashboard e alertas.

Ainda não havia um desenho único do sistema compartilhado por todos. É preciso decidir como o IDS tradicional e o modelo de ML se relacionam: se um substitui o outro, se um alimenta o outro ou se trabalham lado a lado.

## Decisão

Adotar, como hipótese de trabalho, a **detecção em paralelo**:

1. O tráfego de rede (arquivos PCAP ou captura ao vivo) alimenta **dois caminhos independentes**.
2. **Caminho de assinaturas:** o Suricata lê o tráfego e gera logs e alertas a partir de regras.
3. **Caminho de ML:** um extrator de fluxos transforma o tráfego em features por fluxo, e o modelo de ML classifica cada fluxo.
4. O **dashboard** reúne as duas saídas (alertas do Suricata e classificações do modelo) para visualização em tempo real.

Ver o diagrama em [docs/arquitetura-ids.md](../arquitetura-ids.md).

## Alternativas consideradas

- **Somente Suricata:** mais simples, mas não entrega o modelo de ML previsto no plano e depende de assinaturas conhecidas.
- **Somente modelo de ML:** perde a cobertura madura de regras para ataques conhecidos e dificulta a comparação com um IDS de referência.
- **Suricata alimentando o modelo (em série):** os alertas do Suricata viram entrada ou rótulo do modelo. Acopla os dois componentes e pode limitar o modelo ao que as regras já enxergam.

## Consequências

**Vantagens (esperadas)**

- Os dois caminhos podem ser desenvolvidos e testados de forma independente, o que combina com a divisão em duas frentes.
- Permite comparar a detecção por assinaturas com a detecção por ML sobre o mesmo tráfego.
- Se um dos componentes falhar, o outro continua gerando saída.

**Custos e riscos**

- É preciso manter dois pipelines e uma camada que una as duas saídas no dashboard.
- Pode haver alertas duplicados ou divergentes entre Suricata e modelo, que precisarão de critério de apresentação.
- O modelo trabalha sobre fluxos, não sobre pacotes individuais; ataques que dependem do conteúdo dos pacotes podem não ser vistos por esse caminho.

## Pendências para aceitar este ADR

- Confirmar com o grupo que a decisão é a certa.
- Revisão e aprovação do PR por pelo menos uma pessoa do grupo.
- Ao ser aceito, trocar o status para **Aceito**.
