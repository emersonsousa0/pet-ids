#!/usr/bin/env python3
"""Investigação de atribuição de Label, campanhas de ataque e geração do Dataset v2."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    average_precision_score,
    f1_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

# Reaproveitar funções do audit_dataset.py
sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_dataset import (
    COMMON_COLS,
    NUMERIC_CONTINUOUS_COLS,
    RANDOM_STATE,
    _build_pipeline,
    _eval_binary,
    _normalize_common,
    _round_sig,
)

BG_PORTS = {5355, 5353, 137, 138, 67, 68, 1900}


def _match_orig_prep(orig: pd.DataFrame, prep: pd.DataFrame) -> pd.DataFrame:
    """Casa preparado com original pelas 16 colunas em comum, trazendo Stime, dsport, srcip, dstip."""
    orig_n = _normalize_common(orig)
    prep_n = _normalize_common(prep)
    # Para cada combinação única das 16 colunas no original, pegamos a primeira ocorrência de metadados
    meta = orig_n.drop_duplicates(subset=COMMON_COLS).copy()
    merged = prep_n.merge(
        meta[COMMON_COLS + ["srcip", "dstip", "dsport", "Stime", "Ltime"]],
        on=COMMON_COLS,
        how="left",
    )
    merged["dsport_num"] = pd.to_numeric(merged["dsport"], errors="coerce").fillna(-1).astype(int)
    merged["Stime_dt"] = pd.to_datetime(merged["Stime"], errors="coerce")
    return merged


def run_part_1(orig: pd.DataFrame, prep_merged: pd.DataFrame, out_dir: Path) -> dict[str, Any]:
    """Parte 1: como o Label foi atribuído."""
    orig_n = _normalize_common(orig)
    orig_n["Stime_dt"] = pd.to_datetime(orig_n["Stime"], errors="coerce")
    orig_n["dsport_num"] = pd.to_numeric(orig_n["dsport"], errors="coerce").fillna(-1).astype(int)

    # 1.1 Linha do tempo em blocos de 1 minuto
    orig_valid = orig_n.dropna(subset=["Stime_dt"]).copy()
    orig_valid["min_bin"] = orig_valid["Stime_dt"].dt.floor("1min")
    timeline = (
        orig_valid.groupby("min_bin")
        .agg(total=("Label", "size"), atk=("Label", "sum"))
        .reset_index()
    )
    timeline["atk_ratio"] = timeline["atk"] / timeline["total"]
    pure_atk_bins = int((timeline["atk_ratio"] == 1.0).sum())
    pure_ben_bins = int((timeline["atk_ratio"] == 0.0).sum())
    mixed_bins = int(((timeline["atk_ratio"] > 0.0) & (timeline["atk_ratio"] < 1.0)).sum())

    img_dir = out_dir / "img"
    img_dir.mkdir(parents=True, exist_ok=True)
    plt.figure(figsize=(10, 4))
    plt.plot(timeline["min_bin"], timeline["atk_ratio"], marker=".", linestyle="-", lw=1)
    plt.xlabel("Tempo (blocos de 1 min)")
    plt.ylabel("Proporção de Label=1")
    plt.title("Linha do Tempo: Proporção de Ataques por Minuto (Original)")
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    timeline_path = img_dir / "timeline_label_ratio.png"
    plt.savefig(timeline_path, dpi=150)
    plt.close()

    # 1.2 Teste decisivo: classificador usando SOMENTE Stime (segundos desde início e hora)
    t0 = orig_valid["Stime_dt"].min()
    orig_valid["secs_from_start"] = (orig_valid["Stime_dt"] - t0).dt.total_seconds()
    orig_valid["hour"] = orig_valid["Stime_dt"].dt.hour
    groups_5m = orig_valid["Stime_dt"].dt.floor("5min").astype(str)
    gkf = GroupKFold(n_splits=5)
    pipe_time = _build_pipeline([], ["secs_from_start", "hour"], "rf")
    oof_prob = np.zeros(len(orig_valid))
    for tr_i, te_i in gkf.split(orig_valid, orig_valid["Label"], groups_5m):
        pipe_time.fit(orig_valid.iloc[tr_i][["secs_from_start", "hour"]], orig_valid.iloc[tr_i]["Label"])
        oof_prob[te_i] = pipe_time.predict_proba(orig_valid.iloc[te_i][["secs_from_start", "hour"]])[:, 1]
    time_only_metrics = _eval_binary(orig_valid["Label"].to_numpy(), oof_prob)

    # 1.3 Tráfego de fundo dentro vs fora das janelas de ataque (blocos 1min com atk_ratio >= 0.5)
    atk_bins = set(timeline[timeline["atk_ratio"] >= 0.5]["min_bin"])
    orig_valid["in_atk_window"] = orig_valid["min_bin"].isin(atk_bins)

    bg_services = {
        "LLMNR_5355": orig_valid["dsport_num"] == 5355,
        "mDNS_5353": orig_valid["dsport_num"] == 5353,
        "NetBIOS_137_138": orig_valid["dsport_num"].isin([137, 138]),
        "DHCP_67_68": orig_valid["dsport_num"].isin([67, 68]),
        "ICMPv6": orig_valid["proto"].str.contains("ICMPv6|IPv6-ICMP", case=False, na=False),
        "SSDP_1900": orig_valid["dsport_num"] == 1900,
    }
    bg_stats = {}
    for name, mask in bg_services.items():
        sub = orig_valid[mask]
        in_w = sub[sub["in_atk_window"]]
        out_w = sub[~sub["in_atk_window"]]
        bg_stats[name] = {
            "total": int(len(sub)),
            "in_window_total": int(len(in_w)),
            "in_window_atk_pct": float(in_w["Label"].mean() * 100) if len(in_w) > 0 else 0.0,
            "out_window_total": int(len(out_w)),
            "out_window_atk_pct": float(out_w["Label"].mean() * 100) if len(out_w) > 0 else 0.0,
        }

    # 1.4 Conflitos: mesma chave de quase-duplicata no preparado com Label diferente
    df_q = prep_merged.copy()
    for col in NUMERIC_CONTINUOUS_COLS:
        df_q[col] = _round_sig(df_q[col], sig=3)
    cmp_cols = [c for c in COMMON_COLS if c != "Label"]
    df_q["_qdup_key"] = df_q[cmp_cols].astype(str).agg("|".join, axis=1)
    grp_lbl = df_q.groupby("_qdup_key")["Label"].nunique()
    conflict_keys = set(grp_lbl[grp_lbl > 1].index)
    conflict_rows = df_q[df_q["_qdup_key"].isin(conflict_keys)]
    top10_conflicts = (
        conflict_rows.groupby(["_qdup_key", "proto", "dsport_num", "state", "service"])
        .agg(total=("Label", "size"), atk=("Label", "sum"), ben=("Label", lambda s: int((s == 0).sum())))
        .reset_index()
        .sort_values("total", ascending=False)
        .head(10)
        .drop(columns=["_qdup_key"])
        .to_dict(orient="records")
    )

    # 1.5 HTTP no original: combinações (trans_depth=método, res_bdy_len=URI) nas duas classes
    http_orig = orig_n[orig_n["trans_depth"].notna() | orig_n["res_bdy_len"].notna()].copy()
    http_grp = (
        http_orig.groupby(["trans_depth", "res_bdy_len"], dropna=False)
        .agg(
            total=("Label", "size"),
            ben=("Label", lambda s: int((s == 0).sum())),
            atk=("Label", "sum"),
        )
        .reset_index()
    )
    http_both = http_grp[(http_grp["ben"] > 0) & (http_grp["atk"] > 0)].sort_values("total", ascending=False)

    # 1.6 Origem dos ataques por srcip
    src_stats = (
        orig_n.groupby("srcip", dropna=False)
        .agg(total=("Label", "size"), atk=("Label", "sum"), ben=("Label", lambda s: int((s == 0).sum())))
        .reset_index()
        .sort_values("atk", ascending=False)
    )

    # 1.7 Divergência de contagem no original
    label_vc = orig["Label"].value_counts(dropna=False).to_dict()

    return {
        "timeline_1min": {
            "total_bins": int(len(timeline)),
            "pure_attack_bins": pure_atk_bins,
            "pure_benign_bins": pure_ben_bins,
            "mixed_bins": mixed_bins,
            "plot": str(timeline_path),
        },
        "time_only_classifier": time_only_metrics,
        "background_traffic_in_vs_out": bg_stats,
        "quasi_dup_conflicts": {
            "conflict_groups_count": int(len(conflict_keys)),
            "conflict_rows_count": int(len(conflict_rows)),
            "top10_conflicts": top10_conflicts,
        },
        "http_both_classes": {
            "total_combinations_in_both": int(len(http_both)),
            "top15": http_both.head(15).to_dict(orient="records"),
        },
        "srcip_top10": src_stats.head(10).to_dict(orient="records"),
        "orig_label_counts": {str(k): int(v) for k, v in label_vc.items()},
        "conflict_keys": list(conflict_keys),
    }


def run_part_2(prep_merged: pd.DataFrame, gap_min: int = 5) -> tuple[dict[str, Any], pd.DataFrame]:
    """Parte 2: definição de campanhas de ataque."""
    df = prep_merged.copy()
    atk = df[df["Label"] == 1].copy()
    no_stime = int(atk["Stime_dt"].isna().sum())
    atk_valid = atk.dropna(subset=["Stime_dt"]).sort_values(["srcip", "dstip", "proto", "dsport_num", "Stime_dt"]).copy()

    # Calcular gap dentro de cada tupla (srcip, dstip, proto, dsport_num)
    grp_cols = ["srcip", "dstip", "proto", "dsport_num"]
    dt_diff = atk_valid.groupby(grp_cols)["Stime_dt"].diff().dt.total_seconds().fillna(0.0)
    new_camp = (dt_diff > gap_min * 60) | (atk_valid.groupby(grp_cols).cumcount() == 0)
    atk_valid["campaign_num"] = new_camp.cumsum()
    atk_valid["campaign_id"] = "C" + atk_valid["campaign_num"].astype(str).str.zfill(3)

    # Quase-duplicatas por campanha
    for col in NUMERIC_CONTINUOUS_COLS:
        atk_valid[f"_q_{col}"] = _round_sig(atk_valid[col], sig=3)
    q_cols = [f"_q_{c}" for c in NUMERIC_CONTINUOUS_COLS] + ["proto", "state", "service", "ct_state_ttl", "synack", "ackdat"]
    atk_valid["_qkey"] = atk_valid[q_cols].astype(str).agg("|".join, axis=1)

    camp_rows = []
    for cid, g in atk_valid.groupby("campaign_id"):
        qdup_pct = float(g.duplicated(subset=["_qkey"]).mean() * 100)
        ds_top = int(g["dsport_num"].mode().iloc[0])
        proto_top = str(g["proto"].mode().iloc[0])
        is_bg = (ds_top in BG_PORTS) or ("ICMPv6" in proto_top) or ("IPv6-ICMP" in proto_top) or ("IGMP" in proto_top)
        camp_rows.append({
            "campaign_id": cid,
            "start": str(g["Stime_dt"].min()),
            "end": str(g["Stime_dt"].max()),
            "n_flows": int(len(g)),
            "proto": proto_top,
            "dsport": ds_top,
            "state_dom": str(g["state"].mode().iloc[0]),
            "dur_median": float(g["dur"].median()),
            "qdup_pct": qdup_pct,
            "suspect_background": bool(is_bg),
            "srcip_dom": str(g["srcip"].mode().iloc[0]),
        })

    camp_df = pd.DataFrame(camp_rows).sort_values("n_flows", ascending=False).reset_index(drop=True)
    df["campaign_id"] = "none"
    df.loc[atk_valid.index, "campaign_id"] = atk_valid["campaign_id"]

    return {
        "gap_min": gap_min,
        "attacks_without_stime": no_stime,
        "total_campaigns": int(len(camp_df)),
        "suspect_background_campaigns": int(camp_df["suspect_background"].sum()),
        "campaigns_top20": camp_df.head(20).to_dict(orient="records"),
    }, df


def run_part_3(
    prep: pd.DataFrame,
    prep_merged: pd.DataFrame,
    conflict_keys: set[str],
    cap: int = 2000,
    out_csv: str = "data/Dataset_fluxo_ml_v2.csv",
) -> tuple[dict[str, Any], pd.DataFrame]:
    """Parte 3: gerar Dataset_fluxo_ml_v2.csv com label_strict, ambiguous, campaign_id e keep_v2."""
    df = prep.copy()
    df["label_orig"] = df["Label"]

    # IPs atacantes inferidos: IPs com >= 100 fluxos de ataque
    atk_ips_counts = prep_merged[prep_merged["Label"] == 1]["srcip"].value_counts()
    attacker_ips = set(atk_ips_counts[atk_ips_counts >= 100].index)

    is_orig_atk = df["label_orig"] == 1
    in_atk_ip = prep_merged["srcip"].isin(attacker_ips)
    not_bg_port = ~prep_merged["dsport_num"].isin(BG_PORTS)
    not_icmpv6 = ~prep_merged["proto"].str.contains("ICMPv6|IPv6-ICMP|IGMP", case=False, na=False)

    df["label_strict"] = np.where(is_orig_atk & in_atk_ip & not_bg_port & not_icmpv6, 1, 0)

    # Chave de quase-duplicata
    df_q = _normalize_common(df)
    for col in NUMERIC_CONTINUOUS_COLS:
        df_q[col] = _round_sig(df_q[col], sig=3)
    cmp_cols = [c for c in COMMON_COLS if c != "Label"]
    qkey = df_q[cmp_cols].astype(str).agg("|".join, axis=1)

    in_conflict = qkey.isin(conflict_keys)
    diverged = df["label_orig"] != df["label_strict"]
    df["ambiguous"] = np.where(diverged | in_conflict, 1, 0)
    df["campaign_id"] = prep_merged["campaign_id"].values

    # keep_v2: remover ambiguous; deduplicar por qkey; limitar cada campanha a cap (uniformemente no tempo)
    df["_qkey"] = qkey
    df["_Stime_dt"] = prep_merged["Stime_dt"].values
    df["keep_v2"] = 0

    clean_idx = df[df["ambiguous"] == 0].index
    # Benigno único
    ben_clean = df.loc[clean_idx][df.loc[clean_idx, "label_strict"] == 0].drop_duplicates(subset=["_qkey"])
    df.loc[ben_clean.index, "keep_v2"] = 1

    # Ataques por campanha: deduplicar por _qkey, ordenar por tempo e amostrar uniformemente até cap
    atk_clean = df.loc[clean_idx][df.loc[clean_idx, "label_strict"] == 1].drop_duplicates(subset=["_qkey"])
    for cid, g in atk_clean.groupby("campaign_id"):
        g_sorted = g.sort_values("_Stime_dt")
        if len(g_sorted) <= cap:
            df.loc[g_sorted.index, "keep_v2"] = 1
        else:
            pos = np.linspace(0, len(g_sorted) - 1, cap, dtype=int)
            df.loc[g_sorted.index[pos], "keep_v2"] = 1

    v2_out = df.drop(columns=["_qkey", "_Stime_dt"])
    v2_out.to_csv(out_csv, index=False)

    # Tabela comparativa
    def _stats_for(sub: pd.DataFrame, lbl_col: str) -> dict[str, Any]:
        sub_q = _normalize_common(sub)
        for col in NUMERIC_CONTINUOUS_COLS:
            sub_q[col] = _round_sig(sub_q[col], sig=3)
        qk = sub_q[cmp_cols].astype(str).agg("|".join, axis=1)
        return {
            "benign": int((sub[lbl_col] == 0).sum()),
            "attack": int((sub[lbl_col] == 1).sum()),
            "campaigns": int(sub[sub[lbl_col] == 1]["campaign_id"].nunique()),
            "qdup_pct": float(qk.duplicated().mean() * 100) if len(sub) > 0 else 0.0,
        }

    v2_kept = v2_out[v2_out["keep_v2"] == 1]
    return {
        "attacker_ips_inferred": sorted(list(attacker_ips)),
        "diverged_orig_vs_strict": int(diverged.sum()),
        "ambiguous_total": int(df["ambiguous"].sum()),
        "comparison": {
            "original_label": _stats_for(v2_out, "label_orig"),
            "strict_label": _stats_for(v2_out, "label_strict"),
            "v2_final_kept": _stats_for(v2_kept, "label_strict"),
        },
        "out_csv": out_csv,
    }, v2_out


def run_part_4(v2_df: pd.DataFrame, prep_merged: pd.DataFrame) -> dict[str, Any]:
    """Parte 4: efeito nas métricas sobre o v2 (keep_v2 == 1, label_strict)."""
    df = v2_df[v2_df["keep_v2"] == 1].copy()
    df["dsport"] = prep_merged.loc[df.index, "dsport_num"].astype(str)
    df["Stime_dt"] = prep_merged.loc[df.index, "Stime_dt"]
    df = _normalize_common(df)

    all_cat = ["proto", "state", "service", "ct_state_ttl", "dsport"]
    all_num = NUMERIC_CONTINUOUS_COLS + ["synack", "ackdat"]
    models_spec = {
        "A_proto_dsport_state": (["proto", "dsport", "state"], []),
        "C_all_contract_features": (all_cat, all_num),
        "D_C_without_dsport": ([c for c in all_cat if c != "dsport"], all_num),
    }

    # 4.1 Leave-one-campaign-out (usando blocos de 5min para benignos ou campanhas agrupadas)
    # Agrupamos campanhas pequenas (< 20 fluxos) em "C_SMALL" para evitar folds vazios
    camp_counts = df[df["label_strict"] == 1]["campaign_id"].value_counts()
    small_camps = set(camp_counts[camp_counts < 20].index)
    df["camp_eval"] = np.where(df["campaign_id"].isin(small_camps), "C_SMALL", df["campaign_id"])

    ben = df[df["label_strict"] == 0].sort_values("Stime_dt").copy()
    atk = df[df["label_strict"] == 1].copy()
    eval_camps = sorted(atk["camp_eval"].unique())

    # 4.2 & 4.3 Comparação de modelos em GroupKFold (camp_eval para ataques, 5 folds temporais para benignos)
    ben["fold_grp"] = pd.qcut(np.arange(len(ben)), q=min(5, len(ben)), labels=[f"B{i}" for i in range(min(5, len(ben)))])
    df_eval = pd.concat([ben, atk], ignore_index=True)
    y_all = df_eval["label_strict"].to_numpy()
    groups = np.where(df_eval["label_strict"] == 1, df_eval["camp_eval"], df_eval["fold_grp"].astype(str))

    gkf = GroupKFold(n_splits=min(5, len(np.unique(groups))))
    model_results = {}
    for m_name, (c_cols, n_cols) in models_spec.items():
        model_results[m_name] = {}
        for clf_type in ["rf", "logreg"]:
            pipe = _build_pipeline(c_cols, n_cols, clf_type)
            oof_prob = np.zeros(len(df_eval))
            for tr_i, te_i in gkf.split(df_eval, y_all, groups):
                pipe.fit(df_eval.iloc[tr_i][c_cols + n_cols], y_all[tr_i])
                oof_prob[te_i] = pipe.predict_proba(df_eval.iloc[te_i][c_cols + n_cols])[:, 1]
            model_results[m_name][clf_type] = _eval_binary(y_all, oof_prob)

    # 4.1 Detalhe leave-one-campaign-out com Modelo C (RF)
    loco_results = {}
    c_cols, n_cols = models_spec["C_all_contract_features"]
    for i, camp in enumerate(eval_camps):
        # Fatia temporal de benignos para teste
        b_test_mask = ben["fold_grp"] == f"B{i % 5}"
        test_sub = pd.concat([ben[b_test_mask], atk[atk["camp_eval"] == camp]], ignore_index=True)
        train_sub = pd.concat([ben[~b_test_mask], atk[atk["camp_eval"] != camp]], ignore_index=True)
        pipe = _build_pipeline(c_cols, n_cols, "rf")
        pipe.fit(train_sub[c_cols + n_cols], train_sub["label_strict"])
        probs = pipe.predict_proba(test_sub[c_cols + n_cols])[:, 1]
        preds = (probs >= 0.5).astype(int)
        y_t = test_sub["label_strict"].to_numpy()
        rec_c = float(recall_score(y_t, preds, pos_label=1, zero_division=0))
        fp = int(((preds == 1) & (y_t == 0)).sum())
        tn = int(((preds == 0) & (y_t == 0)).sum())
        fpr_c = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
        loco_results[camp] = {"n_attack": int((y_t == 1).sum()), "recall": rec_c, "fpr_benign": fpr_c}

    # 4.4 Reavaliação do IsolationForest (benignos iniciais -> avaliar em benignos finais + ataques)
    cut_b = int(len(ben) * 0.7)
    b_tr = ben.iloc[:cut_b]
    b_te = ben.iloc[cut_b:]
    iso_eval = pd.concat([b_te, atk], ignore_index=True)
    pre = Pipeline([("imp", SimpleImputer(strategy="median")), ("scaler", StandardScaler())])
    X_tr = pre.fit_transform(b_tr[all_num])
    X_ev = pre.transform(iso_eval[all_num])
    y_ev = iso_eval["label_strict"].to_numpy()

    iso = IsolationForest(random_state=RANDOM_STATE, n_estimators=200, n_jobs=-1)
    iso.fit(X_tr)
    scores = -iso.decision_function(X_ev)
    unique_scores = int(pd.Series(scores).nunique())
    roc_auc = float(roc_auc_score(y_ev, scores))
    pr_auc = float(average_precision_score(y_ev, scores))
    fpr_arr, tpr_arr, _ = roc_curve(y_ev, scores)
    rec_at_fpr = {}
    for target_fpr in [0.01, 0.05, 0.10]:
        idx = np.where(fpr_arr <= target_fpr)[0]
        rec_at_fpr[f"fpr_{int(target_fpr*100)}pct"] = float(tpr_arr[idx[-1]]) if len(idx) > 0 else 0.0

    return {
        "loco_by_campaign_C_rf": loco_results,
        "models_comparison_v2": model_results,
        "isolation_forest_v2": {
            "roc_auc": roc_auc,
            "pr_auc": pr_auc,
            "unique_scores_count": unique_scores,
            "total_eval_rows": int(len(y_ev)),
            "recall_at_fpr": rec_at_fpr,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Investigação de rótulos e campanhas pet-ids")
    parser.add_argument("--original", required=True)
    parser.add_argument("--prepared", required=True)
    parser.add_argument("--out", default="docs")
    parser.add_argument("--gap-min", type=int, default=5)
    parser.add_argument("--cap", type=int, default=2000)
    args = parser.parse_args()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    orig = pd.read_csv(args.original, low_memory=False)
    prep = pd.read_csv(args.prepared, low_memory=False)
    prep_merged = _match_orig_prep(orig, prep)

    p1 = run_part_1(orig, prep_merged, out_dir)
    conflict_keys = set(p1.pop("conflict_keys", []))

    p2, prep_with_camp = run_part_2(prep_merged, gap_min=args.gap_min)
    p3, v2_df = run_part_3(prep, prep_with_camp, conflict_keys, cap=args.cap)
    p4 = run_part_4(v2_df, prep_with_camp)

    report = {
        "part_1_label_attribution": p1,
        "part_2_campaigns": p2,
        "part_3_dataset_v2": p3,
        "part_4_metrics_effect": p4,
    }
    json_path = out_dir / "auditoria_rotulos_campanhas.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"Concluído! JSON salvo em {json_path}")


if __name__ == "__main__":
    main()
