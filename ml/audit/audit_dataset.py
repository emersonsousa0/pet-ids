#!/usr/bin/env python3
"""Auditoria do dataset do pet-ids (somente leitura nos dados, sem treino final)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.cluster import KMeans
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    auc,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import GroupKFold, StratifiedShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

RANDOM_STATE = 42
COMMON_COLS = [
    "proto",
    "state",
    "service",
    "dur",
    "sbytes",
    "dbytes",
    "Sload",
    "Dload",
    "Spkts",
    "Dpkts",
    "smeansz",
    "dmeansz",
    "synack",
    "ackdat",
    "ct_state_ttl",
    "Label",
]
NUMERIC_CONTINUOUS_COLS = [
    "dur",
    "sbytes",
    "dbytes",
    "Sload",
    "Dload",
    "Spkts",
    "Dpkts",
    "smeansz",
    "dmeansz",
]


def _normalize_common(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    for col in ["synack", "ackdat"]:
        if col in out.columns:
            if out[col].dtype == bool:
                out[col] = out[col].astype(int)
            else:
                # ORIG tem True/NaN (object); PREP tem 0/1 (int64)
                mapped = out[col].map({True: 1, "True": 1, "true": 1, 1: 1, "1": 1, False: 0, "False": 0, "false": 0, 0: 0, "0": 0})
                out[col] = mapped.fillna(0).astype(int)
    for col in ["service", "ct_state_ttl"]:
        if col in out.columns:
            out[col] = out[col].fillna("none").astype(str)
    for col in ["proto", "state"]:
        if col in out.columns:
            out[col] = out[col].fillna("none").astype(str)
    return out


def _round_sig(series: pd.Series, sig: int = 3) -> pd.Series:
    vals = pd.to_numeric(series, errors="coerce").to_numpy(dtype=float)
    res = np.empty_like(vals)
    for i, v in enumerate(vals):
        if np.isnan(v) or v == 0.0:
            res[i] = v
        else:
            res[i] = float(f"{v:.{sig}g}")
    return pd.Series(res, index=series.index)


def run_analysis_1(orig: pd.DataFrame, prep: pd.DataFrame) -> tuple[dict[str, Any], pd.DataFrame]:
    """Análise 1: o que foi excluído na preparação."""
    orig_n = _normalize_common(orig)
    prep_n = _normalize_common(prep)

    prep_dedup = prep_n[COMMON_COLS].drop_duplicates().copy()
    prep_dedup["_in_prep"] = True

    merged = orig_n.merge(prep_dedup, on=COMMON_COLS, how="left")
    matched_mask = merged["_in_prep"].eq(True).to_numpy(dtype=bool)

    orig_dedup = orig_n[COMMON_COLS].drop_duplicates().copy()
    orig_dedup["_in_orig"] = True
    prep_check = prep_n.merge(orig_dedup, on=COMMON_COLS, how="left")
    unmatched_prep = int((~prep_check["_in_orig"].eq(True)).sum())

    excluded = merged[~matched_mask].copy()
    included = merged[matched_mask].copy()

    http_mask = excluded["trans_depth"].notna() | excluded["res_bdy_len"].notna()
    empty_mask = (~http_mask) & excluded["dur"].isna()
    other_mask = (~http_mask) & (~empty_mask)

    def _counts_by_label(mask: pd.Series) -> dict[str, int]:
        sub = excluded[mask]
        return {
            "total": int(len(sub)),
            "benign": int((sub["Label"] == 0).sum()),
            "attack": int((sub["Label"] == 1).sum()),
        }

    incomp_atk = excluded[empty_mask & (excluded["Label"] == 1)].copy()
    incomp_atk["Stime_dt"] = pd.to_datetime(incomp_atk["Stime"], errors="coerce")
    incomp_atk["time_bin"] = incomp_atk["Stime_dt"].dt.floor("30min").astype(str)

    http_atk = excluded[http_mask & (excluded["Label"] == 1)].copy()
    http_top20 = (
        http_atk.groupby(["trans_depth", "res_bdy_len"], dropna=False)
        .size()
        .reset_index(name="count")
        .sort_values("count", ascending=False)
        .head(20)
        .to_dict(orient="records")
    )

    res = {
        "orig_rows": int(len(orig)),
        "prep_rows": int(len(prep)),
        "matched_orig_rows": int(matched_mask.sum()),
        "excluded_rows": int(len(excluded)),
        "unmatched_prep_rows": unmatched_prep,
        "http_excluded": _counts_by_label(http_mask),
        "incomplete_excluded": _counts_by_label(empty_mask),
        "other_excluded": _counts_by_label(other_mask),
        "incomplete_attacks_by_proto": {str(k): int(v) for k, v in incomp_atk["proto"].value_counts(dropna=False).items()},
        "incomplete_attacks_by_dsport": {
            str(k): int(v) for k, v in incomp_atk["dsport"].value_counts(dropna=False).head(10).items()
        },
        "incomplete_attacks_by_service": {str(k): int(v) for k, v in incomp_atk["service"].value_counts(dropna=False).items()},
        "incomplete_attacks_by_state": {str(k): int(v) for k, v in incomp_atk["state"].value_counts(dropna=False).items()},
        "incomplete_attacks_by_time_bin": {str(k): int(v) for k, v in incomp_atk["time_bin"].value_counts().sort_index().items()},
        "http_attacks_top20_trans_res": http_top20,
        "note_http_methods": "Dataset original não possui colunas de método HTTP nem URL; agrupado por trans_depth e res_bdy_len.",
    }
    return res, included


def run_analysis_2(prep: pd.DataFrame, included_with_meta: pd.DataFrame) -> dict[str, Any]:
    """Análise 2: quase-duplicatas."""
    df = _normalize_common(prep)
    for col in NUMERIC_CONTINUOUS_COLS:
        df[col] = _round_sig(df[col], sig=3)

    cmp_cols = [c for c in COMMON_COLS if c != "Label"]
    df["_qdup_key"] = df[cmp_cols].astype(str).agg("|".join, axis=1)

    is_dup = df.duplicated(subset=["_qdup_key"], keep="first")
    benign_mask = df["Label"] == 0
    attack_mask = df["Label"] == 1

    # Recuperar dsport e Stime do original casado
    meta = _normalize_common(included_with_meta).drop_duplicates(subset=COMMON_COLS).copy()
    df_meta = _normalize_common(prep).merge(
        meta[COMMON_COLS + ["dsport", "Stime"]], on=COMMON_COLS, how="left"
    )
    df["dsport"] = df_meta["dsport"].fillna(-1).astype(int).astype(str)
    df["Stime_dt"] = pd.to_datetime(df_meta["Stime"], errors="coerce")

    top10_groups = (
        df.groupby(["_qdup_key", "proto", "dsport", "state", "service", "Label"], dropna=False)
        .size()
        .reset_index(name="count")
        .sort_values("count", ascending=False)
        .head(10)
        .drop(columns=["_qdup_key"])
        .to_dict(orient="records")
    )

    # Vazamento em split aleatório 80/20
    sss = StratifiedShuffleSplit(n_splits=1, test_size=0.2, random_state=RANDOM_STATE)
    train_idx, test_idx = next(sss.split(df, df["Label"]))
    train_keys = set(df.iloc[train_idx]["_qdup_key"])
    leak_random_pct = float(df.iloc[test_idx]["_qdup_key"].isin(train_keys).mean() * 100)

    # Vazamento em split por tempo 80/20
    df_time = df.sort_values("Stime_dt").reset_index(drop=True)
    cut = int(len(df_time) * 0.8)
    t_train_keys = set(df_time.iloc[:cut]["_qdup_key"])
    leak_time_pct = float(df_time.iloc[cut:]["_qdup_key"].isin(t_train_keys).mean() * 100)

    return {
        "total_rows": int(len(df)),
        "total_quasi_duplicates": int(is_dup.sum()),
        "pct_quasi_duplicates_total": float(is_dup.mean() * 100),
        "pct_quasi_duplicates_benign": float(is_dup[benign_mask].mean() * 100),
        "pct_quasi_duplicates_attack": float(is_dup[attack_mask].mean() * 100),
        "top10_repeated_groups": top10_groups,
        "leakage_random_80_20_pct": leak_random_pct,
        "leakage_time_80_20_pct": leak_time_pct,
    }


def _build_pipeline(cat_cols: list[str], num_cols: list[str], model_type: str) -> Pipeline:
    transformers = []
    if cat_cols:
        transformers.append(
            (
                "cat",
                Pipeline([("imp", SimpleImputer(strategy="constant", fill_value="none")), ("ohe", OneHotEncoder(handle_unknown="ignore"))]),
                cat_cols,
            )
        )
    if num_cols:
        transformers.append(
            (
                "num",
                Pipeline([("imp", SimpleImputer(strategy="median")), ("scaler", StandardScaler())]),
                num_cols,
            )
        )
    pre = ColumnTransformer(transformers=transformers)
    if model_type == "rf":
        clf = RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=RANDOM_STATE, n_jobs=-1)
    else:
        clf = LogisticRegression(max_iter=1000, class_weight="balanced", random_state=RANDOM_STATE)
    return Pipeline([("pre", pre), ("clf", clf)])


def _eval_binary(y_true: np.ndarray, y_prob: np.ndarray, threshold: float = 0.5) -> dict[str, Any]:
    y_pred = (y_prob >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return {
        "f1_attack": float(f1_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "recall_attack": float(recall_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "fpr": fpr,
        "pr_auc_attack": float(average_precision_score(y_true, y_prob)),
        "pr_auc_benign": float(average_precision_score(1 - y_true, 1 - y_prob)),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }


def run_analysis_3(
    prep: pd.DataFrame, included_with_meta: pd.DataFrame
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Análise 3: separabilidade por artefato (baselines triviais)."""
    meta = _normalize_common(included_with_meta).drop_duplicates(subset=COMMON_COLS).copy()
    df = _normalize_common(prep).merge(meta[COMMON_COLS + ["dsport", "Stime"]], on=COMMON_COLS, how="left")
    df["dsport"] = df["dsport"].fillna(-1).astype(int).astype(str)
    df["Stime_dt"] = pd.to_datetime(df["Stime"], errors="coerce")
    df = df.sort_values("Stime_dt").reset_index(drop=True)

    cut = int(len(df) * 0.7)
    train_df = df.iloc[:cut].copy()
    test_df = df.iloc[cut:].copy()

    split_mode = "temporal_70_30"
    degenerate = len(test_df["Label"].unique()) < 2 or len(train_df["Label"].unique()) < 2
    if degenerate:
        split_mode = "group_kfold_5min"

    all_cat = ["proto", "state", "service", "ct_state_ttl", "dsport"]
    all_num = NUMERIC_CONTINUOUS_COLS + ["synack", "ackdat"]

    models_spec = {
        "A_proto_dsport_state": (["proto", "dsport", "state"], []),
        "B_A_plus_service": (["proto", "dsport", "state", "service"], []),
        "C_all_contract_features": (all_cat, all_num),
        "D_C_without_dsport": ([c for c in all_cat if c != "dsport"], all_num),
    }

    results: dict[str, Any] = {"split_mode": split_mode, "degenerate_temporal": bool(degenerate), "models": {}}
    best_model_info: dict[str, Any] = {"name": None, "pr_auc": -1.0, "y_true": None, "y_prob": None}

    y_train = train_df["Label"].to_numpy()
    y_test = test_df["Label"].to_numpy()

    for m_name, (c_cols, n_cols) in models_spec.items():
        results["models"][m_name] = {}
        for clf_type in ["rf", "logreg"]:
            pipe = _build_pipeline(c_cols, n_cols, clf_type)
            if not degenerate:
                pipe.fit(train_df[c_cols + n_cols], y_train)
                y_prob = pipe.predict_proba(test_df[c_cols + n_cols])[:, 1]
                metrics = _eval_binary(y_test, y_prob)
                y_eval_true = y_test
            else:
                groups = df["Stime_dt"].dt.floor("5min").astype(str).fillna("missing")
                gkf = GroupKFold(n_splits=5)
                oof_prob = np.zeros(len(df))
                for tr_i, te_i in gkf.split(df, df["Label"], groups):
                    pipe.fit(df.iloc[tr_i][c_cols + n_cols], df.iloc[tr_i]["Label"])
                    oof_prob[te_i] = pipe.predict_proba(df.iloc[te_i][c_cols + n_cols])[:, 1]
                y_eval_true = df["Label"].to_numpy()
                y_prob = oof_prob
                metrics = _eval_binary(y_eval_true, y_prob)

            results["models"][m_name][clf_type] = metrics
            if metrics["pr_auc_attack"] > best_model_info["pr_auc"]:
                best_model_info = {
                    "name": f"{m_name}_{clf_type}",
                    "pr_auc": metrics["pr_auc_attack"],
                    "y_true": y_eval_true,
                    "y_prob": y_prob,
                }

    return results, best_model_info


def run_analysis_4(best_model_info: dict[str, Any], out_dir: Path) -> dict[str, Any]:
    """Análise 4: métricas realistas de prevalência e gráficos."""
    y_true = best_model_info["y_true"]
    y_prob = best_model_info["y_prob"]

    fpr_arr, tpr_arr, _ = roc_curve(y_true, y_prob)
    prec_arr, rec_arr, _ = precision_recall_curve(y_true, y_prob)

    fpr_at_rec = {}
    for target_rec in [0.90, 0.95, 0.99]:
        idx = np.where(tpr_arr >= target_rec)[0]
        fpr_val = float(fpr_arr[idx[0]]) if len(idx) > 0 else 1.0
        fpr_at_rec[f"recall_{int(target_rec*100)}"] = fpr_val

    # Precisão esperada por prevalência p:
    # P(Atk | +) = (TPR * p) / (TPR * p + FPR * (1 - p))
    # Usando ponto de recall=0.95
    tpr_95 = 0.95
    fpr_95 = fpr_at_rec["recall_95"]
    prevalence_prec = {}
    for p in [0.50, 0.10, 0.01, 0.001]:
        denom = tpr_95 * p + fpr_95 * (1.0 - p)
        prec = float((tpr_95 * p) / denom) if denom > 0 else 0.0
        prevalence_prec[f"prev_{p}"] = prec

    img_dir = out_dir / "img"
    img_dir.mkdir(parents=True, exist_ok=True)

    # Gráfico PR
    plt.figure(figsize=(6, 4.5))
    plt.plot(rec_arr, prec_arr, lw=2, label=f"{best_model_info['name']} (AP={best_model_info['pr_auc']:.4f})")
    plt.xlabel("Recall")
    plt.ylabel("Precision")
    plt.title("Curva Precision-Recall (Classe Ataque)")
    plt.legend(loc="lower left")
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    pr_path = img_dir / "pr_curve.png"
    plt.savefig(pr_path, dpi=150)
    plt.close()

    # Gráfico FPR x Recall
    plt.figure(figsize=(6, 4.5))
    plt.plot(tpr_arr, fpr_arr, lw=2, label=best_model_info["name"])
    plt.xlabel("Recall (TPR)")
    plt.ylabel("False Positive Rate (FPR)")
    plt.title("FPR x Recall")
    plt.legend(loc="upper left")
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    fpr_path = img_dir / "fpr_vs_recall.png"
    plt.savefig(fpr_path, dpi=150)
    plt.close()

    return {
        "best_model": best_model_info["name"],
        "fpr_at_recall": fpr_at_rec,
        "expected_precision_at_recall_95": prevalence_prec,
        "formula": "Precision = (TPR * prev) / (TPR * prev + FPR * (1 - prev))",
        "plots": [str(pr_path), str(fpr_path)],
    }


def run_analysis_5(prep: pd.DataFrame, included_with_meta: pd.DataFrame) -> dict[str, Any]:
    """Análise 5: generalização por tipo de ataque (sem coluna de tipo -> clustering provisório + IsolationForest)."""
    meta = _normalize_common(included_with_meta).drop_duplicates(subset=COMMON_COLS).copy()
    df = _normalize_common(prep).merge(meta[COMMON_COLS + ["dsport", "Stime"]], on=COMMON_COLS, how="left")
    df["dsport"] = df["dsport"].fillna(-1).astype(float)
    df["Stime_dt"] = pd.to_datetime(df["Stime"], errors="coerce")
    df = df.sort_values("Stime_dt").reset_index(drop=True)

    # Sem coluna de tipo de ataque: segmentação provisória com KMeans em ataques
    atk = df[df["Label"] == 1].copy()
    cluster_feats = ["dsport", "dur", "Spkts", "Dpkts"]
    X_atk = SimpleImputer(strategy="median").fit_transform(atk[cluster_feats])
    X_atk_s = StandardScaler().fit_transform(X_atk)
    km = KMeans(n_clusters=4, random_state=RANDOM_STATE, n_init=10)
    atk["cluster"] = km.fit_predict(X_atk_s)
    cluster_summary = (
        atk.groupby("cluster")
        .agg(count=("Label", "size"), top_proto=("proto", lambda s: s.mode().iloc[0]), median_dsport=("dsport", "median"), median_dur=("dur", "median"))
        .reset_index()
        .to_dict(orient="records")
    )

    # IsolationForest treinado só com benigno do período inicial (70% inicial dos benignos)
    benign = df[df["Label"] == 0].copy()
    cut_b = int(len(benign) * 0.7)
    b_train = benign.iloc[:cut_b]
    b_test = benign.iloc[cut_b:]
    eval_df = pd.concat([b_test, atk], ignore_index=True)

    num_cols = NUMERIC_CONTINUOUS_COLS + ["synack", "ackdat"]
    pre = Pipeline([("imp", SimpleImputer(strategy="median")), ("scaler", StandardScaler())])
    X_b_tr = pre.fit_transform(b_train[num_cols])
    X_eval = pre.transform(eval_df[num_cols])
    y_eval = eval_df["Label"].to_numpy()

    iso = IsolationForest(random_state=RANDOM_STATE, n_estimators=200, n_jobs=-1)
    iso.fit(X_b_tr)
    # decision_function: maior = mais normal; invertemos para score de anomalia
    scores = -iso.decision_function(X_eval)
    roc_auc = float(roc_auc_score(y_eval, scores))
    pr_auc = float(average_precision_score(y_eval, scores))
    fpr_arr, tpr_arr, _ = roc_curve(y_eval, scores)
    idx_5 = np.where(fpr_arr <= 0.05)[0]
    rec_at_fpr5 = float(tpr_arr[idx_5[-1]]) if len(idx_5) > 0 else 0.0

    return {
        "has_attack_type_column": False,
        "provisional_clustering_note": "Proposta provisória (KMeans k=4 em proto/dsport/dur/pacotes), não é rótulo verdadeiro.",
        "provisional_clusters": cluster_summary,
        "isolation_forest_benign_only": {
            "roc_auc": roc_auc,
            "pr_auc": pr_auc,
            "recall_at_fpr_5pct": rec_at_fpr5,
        },
    }


def run_analysis_6(prep: pd.DataFrame, included_with_meta: pd.DataFrame) -> dict[str, Any]:
    """Análise 6: perfil do tráfego benigno."""
    meta = _normalize_common(included_with_meta).drop_duplicates(subset=COMMON_COLS).copy()
    df = _normalize_common(prep).merge(
        meta[COMMON_COLS + ["srcip", "dstip", "dsport", "Stime"]], on=COMMON_COLS, how="left"
    )
    df["dsport_num"] = pd.to_numeric(df["dsport"], errors="coerce").fillna(-1).astype(int)
    df["Stime_dt"] = pd.to_datetime(df["Stime"], errors="coerce")
    df["hour"] = df["Stime_dt"].dt.hour

    ben = df[df["Label"] == 0].copy()
    atk = df[df["Label"] == 1].copy()

    # Benigno único após remover quase-duplicatas
    ben_q = ben.copy()
    for col in NUMERIC_CONTINUOUS_COLS:
        ben_q[col] = _round_sig(ben_q[col], sig=3)
    cmp_cols = [c for c in COMMON_COLS if c != "Label"]
    unique_benign = int(ben_q.drop_duplicates(subset=cmp_cols).shape[0])

    # Tráfego periódico de infraestrutura: DHCP (67, 68), mDNS (5353), LLMNR (5355), NetBIOS (137, 138), ICMPv6
    infra_mask = (
        ben["dsport_num"].isin([67, 68, 5353, 5355, 137, 138])
        | ben["proto"].str.contains("ICMPv6|IPv6-ICMP", case=False, na=False)
        | (ben["service"] == "dhcp")
    )
    infra_pct = float(infra_mask.mean() * 100)

    src_ben = set(ben["srcip"].dropna().unique())
    src_atk = set(atk["srcip"].dropna().unique())
    overlap_ips = sorted(list(src_ben.intersection(src_atk)))

    return {
        "benign_total": int(len(ben)),
        "benign_unique_after_qdup": unique_benign,
        "benign_by_proto": {str(k): int(v) for k, v in ben["proto"].value_counts().items()},
        "benign_by_service": {str(k): int(v) for k, v in ben["service"].value_counts().head(10).items()},
        "benign_by_dsport_top10": {str(k): int(v) for k, v in ben["dsport_num"].value_counts().head(10).items()},
        "benign_by_hour": {str(k): int(v) for k, v in ben["hour"].value_counts().sort_index().items()},
        "infra_periodic_pct": infra_pct,
        "distinct_srcip_total": int(df["srcip"].nunique()),
        "distinct_dstip_total": int(df["dstip"].nunique()),
        "dominant_attack_srcip": atk["srcip"].value_counts().head(5).to_dict(),
        "ips_in_both_benign_and_attack": overlap_ips,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Auditoria do dataset pet-ids")
    parser.add_argument("--original", required=True, help="Caminho para o CSV original")
    parser.add_argument("--prepared", required=True, help="Caminho para o CSV preparado")
    parser.add_argument("--out", default="docs", help="Diretório de saída")
    args = parser.parse_args()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    orig = pd.read_csv(args.original, low_memory=False)
    prep = pd.read_csv(args.prepared, low_memory=False)

    a1, included_meta = run_analysis_1(orig, prep)
    a2 = run_analysis_2(prep, included_meta)
    a3, best_model = run_analysis_3(prep, included_meta)
    a4 = run_analysis_4(best_model, out_dir)
    a5 = run_analysis_5(prep, included_meta)
    a6 = run_analysis_6(prep, included_meta)

    report_json = {
        "analysis_1_excluded": a1,
        "analysis_2_quasi_duplicates": a2,
        "analysis_3_separability": a3,
        "analysis_4_prevalence": a4,
        "analysis_5_generalization": a5,
        "analysis_6_benign_profile": a6,
    }
    json_path = out_dir / "auditoria_dataset.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report_json, f, indent=2, ensure_ascii=False)
    print(f"JSON salvo em {json_path}")


if __name__ == "__main__":
    main()
