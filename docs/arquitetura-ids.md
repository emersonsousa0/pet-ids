# Arquitetura do IDS (rascunho)

Diagrama associado ao [ADR 003](adr/003-deteccao-em-paralelo-suricata-ml.md). Status: hipótese, ainda não aceita.

```mermaid
flowchart LR
    T["Tráfego de rede<br/>PCAP ou ao vivo"]
    S["Suricata<br/>regras e alertas"]
    E["Extrator de fluxos<br/>features por fluxo"]
    A["Alertas do IDS<br/>logs do Suricata"]
    M["Modelo de ML<br/>classifica cada fluxo"]
    D["Dashboard<br/>visão em tempo real"]

    T --> S
    T --> E
    S --> A
    E --> M
    A --> D
    M --> D

    classDef f1 fill:#E1F5EE,stroke:#0F6E56,color:#085041
    classDef f2 fill:#EEEDFE,stroke:#534AB7,color:#3C3489
    classDef src fill:#F1EFE8,stroke:#5F5E5A,color:#444441
    class S,E f1
    class A,M,D f2
    class T src
```

**Legenda:** verde = Frente 1 (captura e integração); roxo = Frente 2 (ML, alertas e dashboard); cinza = fonte de dados.
