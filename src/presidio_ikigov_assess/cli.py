"""Typer-based CLI for the IKI-Gov Assessment Tool.

Entry point: iga  (registered in pyproject.toml)

Commands:
  iga assess   — run an assessment (parameter-driven or --interactive wizard)
  iga gate     — check readiness for a specific gate G0–G5
  iga report   — render an assessment to Markdown or JSON (stdout or --output file)
  iga iso-gap  — map results to ISO/IEC 42001 clause coverage
  iga euaiact-gap — map results to EU AI Act high-risk obligations (Art. 9–18, 72)
  iga list     — list saved assessments from the local store
  iga portfolio— aggregate saved assessments (M1–M6 + blocked gates)
  iga trend    — maturity delta between two saved assessments
  iga delete   — hard-delete saved assessments for a use case
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from presidio_ikigov_assess import __version__, store
from presidio_ikigov_assess import bundle as bundle_mod
from presidio_ikigov_assess import content as content_mod
from presidio_ikigov_assess import evidence as evidence_mod
from presidio_ikigov_assess.checklist import ITEMS_BY_GATE
from presidio_ikigov_assess.classify import classify_app
from presidio_ikigov_assess.euaiact import evaluate_euaiact
from presidio_ikigov_assess.gates import evaluate_all_gates, evaluate_gate
from presidio_ikigov_assess.i18n import t
from presidio_ikigov_assess.iso import evaluate_iso_coverage
from presidio_ikigov_assess.renderer import (
    gate_detail_segments,
    print_assessment,
    print_euaiact,
    print_iso_coverage,
    print_portfolio,
    print_saved_list,
    print_trend,
    render_euaiact_json,
    render_gate_json,
    render_iso_json,
    render_json,
    render_markdown,
    render_portfolio_json,
    render_saved_list_json,
    render_trend_json,
)
from presidio_ikigov_assess.sanitize import (
    ValidationError,
    terminal_safe,
    validate_date,
    validate_format,
    validate_gate,
    validate_item_ids,
    validate_lang,
    validate_output_path,
    validate_risk_class,
    validate_use_case,
)
from presidio_ikigov_assess.scoring import compute_scores
from presidio_ikigov_assess.security import (
    DepCheckResult,
    SessionLimitError,
    dep_check_available,
    dep_check_status,
    enforce_persistent_session_limit,
    log_security_event,
    session_limit,
)
from presidio_ikigov_assess.trend import TrendError, compute_trend, select_trend_pair
from presidio_ikigov_assess.workshop import workshop_app

app = typer.Typer(
    name="iga",
    help="IKI-Gov Assessment Tool — assess AI use cases against the IKI-Gov Reference Model.",
    add_completion=False,
    no_args_is_help=True,
)
app.add_typer(classify_app, name="classify")
app.add_typer(workshop_app, name="workshop")

console = Console()
err_console = Console(stderr=True)

_NO_DEP_CHECK: bool = False

# Env-var bypass: set IGA_NO_DEP_CHECK=1 to suppress the dep check without
# passing --no-dep-check on the command line.  Used internally by workshop mode
# (air-gapped customer sites) and testable via monkeypatch.
_ENV_NO_DEP_CHECK = "IGA_NO_DEP_CHECK"

# CI exit codes for --assert-gate (v0.3.0): distinct from the general error
# code 1, so pipelines can branch on gate status without parsing output.
GATE_EXIT_CODES: dict[str, int] = {"OPEN": 0, "PARTIAL": 2, "BLOCKED": 3}


def _version_callback(value: bool) -> None:
    """Print the installed version and exit.

    Eager so ``iga --version`` answers before the startup dependency check runs:
    asking which version is installed must not require network access.
    """
    if value:
        console.print(f"iga {__version__}")
        raise typer.Exit()


@app.callback()
def main_callback(
    ctx: typer.Context,
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        help="Show the installed version and exit.",
        callback=_version_callback,
        is_eager=True,
    ),
    no_dep_check: bool = typer.Option(
        False,
        "--no-dep-check",
        help="Skip the on-startup CVE/dependency check (for offline/CI use).",
        is_eager=True,
    ),
    allow_builtin_override: bool = typer.Option(
        False,
        "--allow-builtin-override",
        help=(
            "Let an external content or profile pack replace a built-in framework_id "
            "(also IGA_ALLOW_BUILTIN_OVERRIDE=1). Refused by default."
        ),
    ),
) -> None:
    """IKI-Gov Assessment Tool (iga).

    The version is not repeated here: ``typer.Typer(help=...)`` above takes
    precedence over this docstring, so a literal written here would never render
    and would silently rot. ``iga --version`` reads ``__version__`` instead.
    """
    global _NO_DEP_CHECK
    if allow_builtin_override:
        # The loader reads the env var, so the flag reaches every command that loads packs.
        os.environ[content_mod.ALLOW_OVERRIDE_ENV] = "1"
    # IGA_NO_DEP_CHECK=1 bypasses the dep check without --no-dep-check on argv.
    # Workshop mode automatically sets this env var (air-gapped customer sites:
    # pip-audit requires network access which would hang then time out, emitting
    # a noisy "inconclusive" warning — the opposite of a smooth projector demo).
    env_bypass = os.environ.get(_ENV_NO_DEP_CHECK, "").strip() == "1"
    # Auto-bypass for workshop subcommand: check if the invoked sub-command group
    # is "workshop" so no explicit --no-dep-check is required on the customer site.
    invoked = ctx.invoked_subcommand or ""
    workshop_bypass = invoked == "workshop"
    _NO_DEP_CHECK = no_dep_check or env_bypass or workshop_bypass

    if not _NO_DEP_CHECK:
        _run_dep_check_quietly()


def _run_dep_check_quietly() -> None:
    if not dep_check_available():
        err_console.print(f"[dim]{t('dep_check_unavailable', 'en')}[/dim]")
        return
    err_console.print(f"[dim]{t('dep_check_start', 'en')}[/dim]")
    status = dep_check_status(verbose=False)
    if status is DepCheckResult.CLEAN:
        err_console.print(f"[dim]{t('dep_check_ok', 'en')}[/dim]")
    elif status is DepCheckResult.VULNERABLE:
        err_console.print(f"[yellow]{t('dep_check_warn', 'en')}[/yellow]")
    elif status is DepCheckResult.UNAVAILABLE:
        err_console.print(f"[dim]{t('dep_check_unavailable', 'en')}[/dim]")
    else:
        # Inconclusive (timeout / tool error): do not imply the scan was clean.
        err_console.print(f"[yellow]{t('dep_check_inconclusive', 'en')}[/yellow]")


def _parse_answers(
    affirm_raw: Optional[str],
    skip_raw: Optional[str],
    lang: str,
) -> tuple[frozenset[str], frozenset[str]]:
    """Parse and validate --affirm and --skip option strings."""
    try:
        affirmed = frozenset(validate_item_ids(affirm_raw or ""))
        skipped = frozenset(validate_item_ids(skip_raw or ""))
    except ValidationError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(1) from exc

    overlap = affirmed & skipped
    if overlap:
        err_console.print(
            f"[red]Error:[/red] Item IDs appear in both --affirm and --skip: "
            f"{', '.join(sorted(overlap))}"
        )
        raise typer.Exit(1)

    return affirmed, skipped


def _validated(value: str, validator, lang: str) -> str:
    try:
        return validator(value)
    except ValidationError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(1) from exc


def _read_file(path: str, lang: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        err_console.print(f"[red]Error:[/red] could not read {path}: {exc}")
        raise typer.Exit(1) from exc


def _resolve_sign_key(
    sign_key: Optional[str], sign_key_file: Optional[str], lang: str
) -> Optional[str]:
    """Resolve the manifest HMAC seal key, preferring sources that stay off argv.

    Precedence: ``--sign-key-file`` (path) > ``--sign-key`` (inline) > ``$IGA_SIGN_KEY``.
    The file and env-var paths keep the secret out of shell history and the process list;
    ``--sign-key`` is kept for convenience but is the least private option. Whitespace
    around a file's contents is stripped (so ``echo key > file`` works); an empty env var
    counts as unset.
    """
    if sign_key_file is not None:
        path = _validated(sign_key_file, validate_output_path, lang)
        return _read_file(path, lang).strip()
    if sign_key is not None:
        return sign_key
    return os.environ.get("IGA_SIGN_KEY") or None


REQUIRE_EVIDENCE_HELP = (
    "Fail-closed: an item counts as affirmed only if a reference in --evidence verifies "
    "against --trust. Bare --affirm / wizard answers are recorded as 'asserted' and do not "
    "count; with no --evidence or no --trust nothing counts."
)


def _evidence_option():
    return typer.Option(
        None,
        "--evidence",
        help="Signed EvidenceRef JSON from a presidio-hardened-* control (affirms items).",
    )


def _trust_option():
    return typer.Option(
        None,
        "--trust",
        help="Trust-store JSON {signer: key|entry} used to verify evidence signatures.",
    )


def _require_evidence_option():
    return typer.Option(False, "--require-evidence", help=REQUIRE_EVIDENCE_HELP)


def _load_evidence_inputs(
    evidence_path: Optional[str], trust_path: Optional[str], lang: str
) -> tuple[list[evidence_mod.EvidenceRef], Optional[dict[str, dict[str, object]]]]:
    """Read and validate the optional evidence document and trust store (fail-closed)."""
    refs: list[evidence_mod.EvidenceRef] = []
    trust: Optional[dict[str, dict[str, object]]] = None
    try:
        if evidence_path is not None:
            path = _validated(evidence_path, validate_output_path, lang)
            refs = evidence_mod.load_evidence(_read_file(path, lang))
        if trust_path is not None:
            path = _validated(trust_path, validate_output_path, lang)
            trust = evidence_mod.load_trust_store(_read_file(path, lang))
    except evidence_mod.EvidenceError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(1) from exc
    return refs, trust


def _resolve_answers(
    affirmed: frozenset[str],
    skipped: frozenset[str],
    evidence_path: Optional[str],
    trust_path: Optional[str],
    require_evidence: bool,
    lang: str,
) -> evidence_mod.Affirmations:
    """The one place self-attested answers, signed evidence and the policy meet.

    Every command that takes answers goes through here (v0.26.0 S-1), so
    ``--require-evidence`` means the same thing everywhere: only an item whose
    evidence-ref verifies against the trust store counts; a bare affirmation is
    recorded as *asserted*, named on stderr, and not counted.
    """
    refs, trust = _load_evidence_inputs(evidence_path, trust_path, lang)
    aff = evidence_mod.resolve_affirmations(
        affirmed, skipped, refs, trust, require_evidence=require_evidence
    )
    if require_evidence and trust is None:
        err_console.print(f"[yellow]{t('require_evidence_no_trust_notice', lang)}[/yellow]")
    if aff.asserted:
        err_console.print(
            f"[yellow]{t('require_evidence_asserted_notice', lang, n=len(aff.asserted), items=', '.join(sorted(aff.asserted)))}[/yellow]"
        )
    if evidence_path is not None or require_evidence:
        log_security_event(
            {
                "event": "iga-evidence-attached",
                "n_refs": aff.n_refs,
                "n_verified": aff.n_verified,
                "n_affirmed": len(aff.affirmed),
                "n_asserted_not_counted": len(aff.asserted),
                "require_evidence": require_evidence,
                "trust": trust is not None,
                "lang": lang,
            }
        )
    return aff


@app.command()
def assess(
    use_case: str = typer.Option(
        "unnamed",
        "--use-case",
        "-u",
        help="AI use-case identifier (alphanumeric, hyphens, underscores; max 128 chars).",
    ),
    risk_class: str = typer.Option(
        "medium",
        "--risk-class",
        "-r",
        help="Risk class: low | medium | high.",
    ),
    lang: str = typer.Option(
        "en",
        "--lang",
        "-l",
        help="Output language: de | en.",
    ),
    affirm: Optional[str] = typer.Option(
        None,
        "--affirm",
        help="Comma-separated list of affirmed item IDs, e.g. S1,S2,D1.",
    ),
    skip: Optional[str] = typer.Option(
        None,
        "--skip",
        help="Comma-separated list of skipped item IDs, e.g. I4,I5.",
    ),
    interactive: bool = typer.Option(
        False,
        "--interactive",
        "-i",
        help="Run the step-by-step interactive wizard.",
    ),
    strict: bool = typer.Option(
        False,
        "--strict",
        help="Treat skipped gate-critical items as blocking (implied at --risk-class high).",
    ),
    quiet: bool = typer.Option(
        False,
        "--quiet",
        "-q",
        help="Emit machine-readable JSON only (no progress bars or tables).",
    ),
    save: bool = typer.Option(
        False,
        "--save",
        help="Persist this assessment to the local store (~/.iga/assessments.db).",
    ),
    evidence: Optional[str] = typer.Option(
        None,
        "--evidence",
        help="Signed EvidenceRef JSON from a presidio-hardened-* control (affirms items).",
    ),
    trust: Optional[str] = typer.Option(
        None,
        "--trust",
        help="Trust-store JSON {signer: key} used to verify evidence signatures.",
    ),
    require_evidence: bool = _require_evidence_option(),
) -> None:
    """Assess an AI use case against the IKI-Gov checklist."""
    lang = _validated(lang, validate_lang, lang)
    use_case = _validated(use_case, validate_use_case, lang)
    risk_class = _validated(risk_class, validate_risk_class, lang)

    try:
        enforce_persistent_session_limit()
    except SessionLimitError:
        err_console.print(f"[red]{t('rate_limit_exceeded', lang, limit=session_limit())}[/red]")
        raise typer.Exit(1)

    if interactive:
        from presidio_ikigov_assess.wizard import run_wizard

        try:
            affirmed, skipped_set = run_wizard(lang=lang, risk_class=risk_class, use_case=use_case)
        except (EOFError, KeyboardInterrupt):
            err_console.print(f"\n[yellow]{t('assessment_cancelled', lang)}[/yellow]")
            raise typer.Exit(0)
    else:
        affirmed, skipped_set = _parse_answers(affirm, skip, lang)

    aff = _resolve_answers(affirmed, skipped_set, evidence, trust, require_evidence, lang)
    affirmed, skipped_set = aff.affirmed, aff.skipped
    provenance, coverage = aff.provenance, aff.coverage

    scores = compute_scores(affirmed, skipped_set, risk_class)
    gate_results = evaluate_all_gates(affirmed, skipped_set, risk_class, strict)

    gates_open = [g for g, r in gate_results.items() if r.status.value == "OPEN"]

    log_security_event(
        {
            "event": "iga-assessment-complete",
            "risk_class": risk_class,
            "gates_open": gates_open,
            "lang": lang,
            "overall_score": scores.overall,
        }
    )

    if save:
        store.save_assessment(
            use_case=use_case,
            risk_class=risk_class,
            lang=lang,
            answers={
                "affirmed": sorted(affirmed),
                "asserted": sorted(aff.asserted),
                "skipped": sorted(skipped_set),
            },
            scores={
                **{dim: ds.score for dim, ds in scores.dimensions.items()},
                "overall": scores.overall,
            },
            gates={g: r.status.value for g, r in gate_results.items()},
        )
        log_security_event(
            {"event": "iga-assessment-saved", "risk_class": risk_class, "lang": lang}
        )
        if not quiet:
            err_console.print(f"[green]{t('assessment_saved', lang, use_case=use_case)}[/green]")

    if quiet:
        print(
            render_json(
                use_case,
                risk_class,
                scores,
                gate_results,
                affirmed,
                skipped_set,
                lang,
                provenance,
                coverage,
                aff.asserted,
                aff.require_evidence,
            )
        )
        return

    print_assessment(
        console=console,
        use_case=use_case,
        risk_class=risk_class,
        scores=scores,
        gate_results=gate_results,
        skipped_ids=skipped_set,
        lang=lang,
        coverage=coverage,
        asserted=aff.asserted,
    )


@app.command(name="verify-evidence")
def verify_evidence(
    evidence: str = typer.Option(..., "--evidence", help="Signed EvidenceRef JSON to verify."),
    trust: str = typer.Option(..., "--trust", help="Trust-store JSON {signer: key}."),
    lang: str = typer.Option("en", "--lang", "-l", help="Output language: de | en."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Emit machine-readable JSON only."),
) -> None:
    """Verify the signatures on an evidence document against a trust store (fail-closed).

    Exits 0 only if every reference verifies; exits 1 if any reference fails or the
    documents are malformed.
    """
    lang = _validated(lang, validate_lang, lang)
    evidence = _validated(evidence, validate_output_path, lang)
    trust = _validated(trust, validate_output_path, lang)
    try:
        refs = evidence_mod.load_evidence(_read_file(evidence, lang))
        store_keys = evidence_mod.load_trust_store(_read_file(trust, lang))
    except evidence_mod.EvidenceError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(1) from exc

    results = []
    all_ok = bool(refs)
    reused = evidence_mod.reused_refs(refs)
    for ref in refs:
        # A ref claimed for several items verifies for none (see reused_refs).
        is_reused = (ref.signer, ref.content_hash) in reused
        ok = not is_reused and evidence_mod.verify_ref(ref, store_keys)
        all_ok = all_ok and ok
        results.append(
            {
                "item_id": ref.item_id,
                "signer": ref.signer,
                "verified": ok,
                "reused": is_reused,
                "ledger_ref": ref.ledger_ref,
            }
        )
    log_security_event(
        {"event": "iga-evidence-verified", "n_refs": len(refs), "all_ok": all_ok, "lang": lang}
    )

    if quiet:
        print(json.dumps({"all_verified": all_ok, "refs": results}, ensure_ascii=False))
    else:
        for r in results:
            mark = (
                t("verify_evidence_ok", lang) if r["verified"] else t("verify_evidence_fail", lang)
            )
            colour = "green" if r["verified"] else "red"
            console.print(
                f"[{colour}]{mark}[/{colour}] {terminal_safe(r['item_id'])}"
                f"  signer={terminal_safe(r['signer'])}"
            )
        if not refs:
            err_console.print(f"[yellow]{t('verify_evidence_no_refs', lang)}[/yellow]")
    if not all_ok:
        raise typer.Exit(1)


@app.command()
def certify(
    gate_id: str = typer.Option(..., "--gate", "-g", help="Gate identifier: G0–G5."),
    use_case: str = typer.Option("unnamed", "--use-case", "-u", help="AI use-case identifier."),
    risk_class: str = typer.Option(
        "medium", "--risk-class", "-r", help="Risk class: low | medium | high."
    ),
    lang: str = typer.Option("en", "--lang", "-l", help="Output language: de | en."),
    affirm: Optional[str] = typer.Option(
        None, "--affirm", help="Comma-separated affirmed item IDs."
    ),
    skip: Optional[str] = typer.Option(None, "--skip", help="Comma-separated skipped item IDs."),
    strict: bool = typer.Option(
        False, "--strict", help="Treat skipped gate-critical items as blocking."
    ),
    evidence: Optional[str] = typer.Option(
        None,
        "--evidence",
        help="Signed EvidenceRef JSON; refs affirming gate items are embedded in the certificate.",
    ),
    trust: Optional[str] = typer.Option(
        None,
        "--trust",
        help="Trust-store JSON required when --evidence is supplied.",
    ),
    require_evidence: bool = typer.Option(
        False,
        "--require-evidence",
        help=(
            "Fail-closed: only items with a verified evidence-ref are affirmed in the "
            "certificate; bare --affirm items are dropped (named on stderr) and the "
            "certificate records require_evidence=true. Embedded refs are always verified."
        ),
    ),
    issuer: str = typer.Option(
        ..., "--issuer", help="Issuer id embedded in the certificate and signed over."
    ),
    sign_alg: str = typer.Option(
        "ed25519", "--sign-alg", help="Issuer signature algorithm: ed25519 | hmac-sha256."
    ),
    sign_key: Optional[str] = typer.Option(
        None,
        "--sign-key",
        help="Issuer signing key, inline. Prefer --sign-key-file or $IGA_SIGN_KEY.",
    ),
    sign_key_file: Optional[str] = typer.Option(
        None,
        "--sign-key-file",
        help="File holding the issuer signing key (keeps it off argv; also reads $IGA_SIGN_KEY).",
    ),
    parent: Optional[list[str]] = typer.Option(
        None,
        "--parent",
        help=(
            "Content hash (lowercase hex) of upstream evidence this decision rests on "
            "(ADR-0002 provenance parent, e.g. the classification document or the "
            "workshop manifest). Repeatable; signed over."
        ),
    ),
    valid_days: Optional[int] = typer.Option(
        None,
        "--valid-days",
        min=1,
        max=3650,
        help="Validity in days; sets a signed `not_after` bound. Omit for no expiry.",
    ),
    output: Optional[str] = typer.Option(
        None, "--output", "-o", help="Write the certificate JSON here instead of stdout."
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Emit the certificate JSON only."),
) -> None:
    """Emit a signed gate certificate — the certificate IS the proof of the decision.

    Recomputes the gate decision, records the sufficient affirmation set with any
    embedded signed evidence-refs, embeds the decision predicate inputs so any
    third party can recompute the decision locally (no DB, no engine), and signs
    it as *issuer*. Verify with ``iga verify-certificate``.
    """
    from presidio_ikigov_assess import certificate as cert_mod

    lang = _validated(lang, validate_lang, lang)
    gate_id = _validated(gate_id, validate_gate, lang)
    use_case = _validated(use_case, validate_use_case, lang)
    risk_class = _validated(risk_class, validate_risk_class, lang)
    out_path = _validated(output, validate_output_path, lang) if output is not None else None

    seal_key = _resolve_sign_key(sign_key, sign_key_file, lang)
    if seal_key is None:
        err_console.print(f"[red]{t('cert_err_no_key', lang)}[/red]")
        raise typer.Exit(1)

    affirmed, skipped_set = _parse_answers(affirm, skip, lang)

    # Load evidence refs so verified refs can be embedded verbatim in the cert.
    refs_by_item: dict[str, evidence_mod.EvidenceRef] = {}
    if evidence is not None:
        if trust is None:
            err_console.print("[red]Error:[/red] --trust is required when --evidence is supplied")
            raise typer.Exit(1)
        ev_path = _validated(evidence, validate_output_path, lang)
        try:
            refs = evidence_mod.load_evidence(_read_file(ev_path, lang))
            tr_path = _validated(trust, validate_output_path, lang)
            trust_store = evidence_mod.load_trust_store(_read_file(tr_path, lang))
            failed_ref = next(
                (ref for ref in refs if not evidence_mod.verify_ref(ref, trust_store)), None
            )
            if failed_ref is not None:
                err_console.print(
                    "[red]Error:[/red] evidence ref failed verification: "
                    f"item_id={failed_ref.item_id} signer={failed_ref.signer} "
                    f"content_hash={failed_ref.content_hash}"
                )
                raise typer.Exit(1)
            result = evidence_mod.classify(refs, trust_store, require_verified=True)
        except evidence_mod.EvidenceError as exc:
            err_console.print(f"[red]Error:[/red] {exc}")
            raise typer.Exit(1) from exc
        affirmed_via_evidence = result.affirmed - skipped_set
        affirmed = affirmed | affirmed_via_evidence
        refs_by_item = dict(result.refs_by_item)

    if require_evidence:
        # Same policy as every other command (v0.26.0 S-1): a self-attested item
        # without a verified ref is not affirmed. The certificate's partition
        # records it as denied and its `grounding` is therefore evidence-verified.
        asserted = affirmed - set(refs_by_item)
        if asserted:
            err_console.print(
                f"[yellow]{t('require_evidence_asserted_notice', lang, n=len(asserted), items=', '.join(sorted(asserted)))}[/yellow]"
            )
        affirmed = affirmed - asserted

    assessed_at = cert_mod.now_iso()
    not_after = cert_mod.add_days(assessed_at, valid_days) if valid_days is not None else None
    try:
        document = cert_mod.build_certificate(
            use_case=use_case,
            gate=gate_id,
            risk_class=risk_class,
            affirmed=affirmed,
            skipped=skipped_set,
            strict=strict,
            evidence_refs=refs_by_item,
            issuer=issuer,
            assessed_at=assessed_at,
            parents=parent or None,
            not_after=not_after,
            require_evidence=require_evidence,
        )
        cert_mod.sign(document, alg=sign_alg, key_hex_or_secret=seal_key, signer=issuer)
    except cert_mod.CertificateError as exc:
        err_console.print(f"[red]{t('cert_err_build', lang, detail=str(exc))}[/red]")
        raise typer.Exit(1) from exc

    cert_text = json.dumps(document, indent=2, ensure_ascii=False)

    log_security_event(
        {
            "event": "iga-certify",
            "gate": gate_id,
            "decision": document["decision"],
            "risk_class": risk_class,
            "sign_alg": sign_alg,
            "embedded_evidence": len(refs_by_item),
            "grounding": document["grounding"],
            "parents": len(parent or ()),
            "not_after": not_after,
            "lang": lang,
        }
    )

    if out_path is not None:
        if Path(out_path).is_symlink():
            err_console.print(f"[red]Error:[/red] {t('output_is_symlink', lang, path=out_path)}")
            raise typer.Exit(1)
        try:
            Path(out_path).write_text(cert_text + "\n", encoding="utf-8")
        except OSError as exc:
            err_console.print(f"[red]Error:[/red] could not write certificate: {exc}")
            raise typer.Exit(1) from exc
        if not quiet:
            console.print(f"[green]{t('cert_written', lang, path=out_path)}[/green]")
            console.print(
                f"[dim]{t('cert_decision_label', lang, gate=gate_id, decision=document['decision'])}[/dim]"
            )
        return

    print(cert_text)


@app.command(name="verify-certificate")
def verify_certificate_cmd(
    certificate: str = typer.Option(..., "--certificate", help="Gate certificate JSON to verify."),
    trust: str = typer.Option(..., "--trust", help="Trust-store JSON {signer: key|entry}."),
    at: Optional[str] = typer.Option(
        None,
        "--at",
        help="Verify as of this UTC instant (YYYY-MM-DDTHH:MM:SSZ) instead of now.",
    ),
    min_grounding: Optional[str] = typer.Option(
        None,
        "--min-grounding",
        help="Require the affirmation set's grounding: self | evidence-verified.",
    ),
    min_evidence_tier: Optional[str] = typer.Option(
        None,
        "--min-evidence-tier",
        help=(
            "Require embedded evidence-refs, each declaring at least: attested | optimistic"
            " | zk. A certificate with no embedded ref fails this check."
        ),
    ),
    lang: str = typer.Option("en", "--lang", "-l", help="Output language: de | en."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Emit machine-readable JSON only."),
) -> None:
    """Verify a gate certificate against a trust store — locally, fail-closed, DB-free.

    Verifies the issuer signature, re-verifies every embedded evidence-ref, and
    recomputes the gate decision from the embedded predicate inputs, comparing it
    to the claim. Never reads the assessments DB. Exits 0 only if every check
    passes; exits 1 with a distinct reason otherwise (bad signature, evidence-ref
    failure, decision mismatch, unknown schema, ...).
    """
    from presidio_ikigov_assess import certificate as cert_mod

    lang = _validated(lang, validate_lang, lang)
    cert_path = _validated(certificate, validate_output_path, lang)
    trust_path = _validated(trust, validate_output_path, lang)

    try:
        document = json.loads(_read_file(cert_path, lang))
    except json.JSONDecodeError as exc:
        err_console.print(f"[red]Error:[/red] invalid certificate JSON: {exc.msg}")
        raise typer.Exit(1) from exc
    try:
        trust_store = evidence_mod.load_trust_store(_read_file(trust_path, lang))
    except evidence_mod.EvidenceError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(1) from exc

    now = None
    if at is not None:
        now = cert_mod.parse_timestamp(at)
        if now is None:
            err_console.print(f"[red]Error:[/red] {t('cert_err_bad_at', lang)}")
            raise typer.Exit(1)
    if min_grounding is not None and min_grounding not in cert_mod.GROUNDINGS:
        err_console.print(f"[red]Error:[/red] {t('cert_err_bad_grounding', lang)}")
        raise typer.Exit(1)
    if min_evidence_tier is not None and min_evidence_tier not in evidence_mod.ASSURANCE_TIERS:
        err_console.print(f"[red]Error:[/red] {t('cert_err_bad_tier', lang)}")
        raise typer.Exit(1)

    result = cert_mod.verify_certificate(
        document,
        trust_store,
        now=now,
        min_grounding=min_grounding,
        min_evidence_tier=min_evidence_tier,
    )

    log_security_event(
        {
            "event": "iga-verify-certificate",
            "ok": result.ok,
            "reason": result.reason,
            "signer": result.signer or None,
            "evidence_checked": result.evidence_checked,
            "grounding": result.grounding or None,
            "evidence_tier_min": result.evidence_tier_min or None,
            "lang": lang,
        }
    )

    if quiet:
        print(
            json.dumps(
                {
                    "ok": result.ok,
                    "reason": result.reason,
                    "signer": result.signer or None,
                    "decision_claimed": result.decision_claimed or None,
                    "decision_recomputed": result.decision_recomputed or None,
                    "evidence_checked": result.evidence_checked,
                    "evidence_ok": result.evidence_ok,
                    "grounding": result.grounding or None,
                    "evidence_tier_min": result.evidence_tier_min or None,
                    "not_after": result.not_after or None,
                    "parents": list(result.parents),
                },
                ensure_ascii=False,
            )
        )
    elif result.ok:
        console.print(
            f"[green]{t('cert_verify_ok', lang, signer=terminal_safe(result.signer), decision=result.decision_recomputed)}[/green]"
        )
        console.print(
            f"[dim]{t('cert_verify_grounding', lang, grounding=result.grounding, tier=result.evidence_tier_min or '-')}[/dim]"
        )
    else:
        reason_label = t(f"cert_verify_reason_{result.reason}", lang)
        console.print(f"[red]{t('cert_verify_fail', lang, reason=reason_label)}[/red]")

    if not result.ok:
        raise typer.Exit(1)


@app.command()
def gate(
    gate_id: str = typer.Option(
        ...,
        "--gate",
        "-g",
        help="Gate identifier: G0–G5.",
    ),
    risk_class: str = typer.Option(
        "medium",
        "--risk-class",
        "-r",
        help="Risk class: low | medium | high.",
    ),
    lang: str = typer.Option(
        "en",
        "--lang",
        "-l",
        help="Output language: de | en.",
    ),
    affirm: Optional[str] = typer.Option(
        None,
        "--affirm",
        help="Comma-separated list of affirmed item IDs.",
    ),
    skip: Optional[str] = typer.Option(
        None,
        "--skip",
        help="Comma-separated list of skipped item IDs.",
    ),
    strict: bool = typer.Option(
        False,
        "--strict",
        help="Treat skipped gate-critical items as blocking (implied at --risk-class high).",
    ),
    assert_gate: Optional[str] = typer.Option(
        None,
        "--assert-gate",
        help="Exit with the gate's CI code (0 OPEN / 2 PARTIAL / 3 BLOCKED). Must match --gate.",
    ),
    quiet: bool = typer.Option(
        False,
        "--quiet",
        "-q",
        help="Emit machine-readable JSON only (no progress bars).",
    ),
    evidence: Optional[str] = _evidence_option(),
    trust: Optional[str] = _trust_option(),
    require_evidence: bool = _require_evidence_option(),
) -> None:
    """Check readiness for a specific IKI-Gov lifecycle gate."""
    lang = _validated(lang, validate_lang, lang)
    gate_id = _validated(gate_id, validate_gate, lang)
    risk_class = _validated(risk_class, validate_risk_class, lang)

    affirmed, skipped_set = _parse_answers(affirm, skip, lang)
    aff = _resolve_answers(affirmed, skipped_set, evidence, trust, require_evidence, lang)

    result = evaluate_gate(gate_id, aff.affirmed, aff.skipped, risk_class, strict)
    gate_item_ids = {item.id for item in ITEMS_BY_GATE.get(gate_id, [])}
    asserted_here = sorted(aff.asserted & gate_item_ids)
    status_str = t(result.status.value, lang)

    log_security_event(
        {
            "event": "iga-gate-check",
            "gate": gate_id,
            "status": result.status.value,
            "risk_class": risk_class,
            "strict": strict or risk_class == "high",
            "require_evidence": require_evidence,
            "n_asserted_not_counted": len(asserted_here),
            "lang": lang,
        }
    )

    if quiet:
        print(render_gate_json(result, risk_class, strict, lang, evidence_mod.evidence_block(aff)))
    else:
        colour_map = {"OPEN": "green", "PARTIAL": "yellow", "BLOCKED": "red"}
        colour = colour_map.get(result.status.value, "white")
        line = f"\n[bold]{gate_id}[/bold]  [{colour}]{status_str}[/{colour}]"
        details = gate_detail_segments(result, lang, text_width=50)
        if asserted_here:
            details.append(f"{t('asserted_label', lang)}: {', '.join(asserted_here)}")
        if details:
            line += "  — " + " · ".join(details)
        console.print(line)

    if assert_gate is not None:
        try:
            assert_gate_id = validate_gate(assert_gate)
        except ValidationError as exc:
            err_console.print(f"[red]Error:[/red] {exc}")
            raise typer.Exit(1) from exc

        if assert_gate_id != gate_id:
            err_console.print(
                f"[red]Error:[/red] --assert-gate {assert_gate_id} does not match --gate {gate_id}."
            )
            raise typer.Exit(1)

        code = GATE_EXIT_CODES.get(result.status.value, 1)
        if code == 0:
            if not quiet:
                console.print(f"[green]{t('gate_assert_pass', lang, gate=gate_id)}[/green]")
        else:
            if not quiet:
                err_console.print(
                    f"[red]{t('gate_assert_fail', lang, gate=gate_id, status=status_str)}[/red]"
                )
            raise typer.Exit(code)


@app.command()
def report(
    use_case: str = typer.Option(
        "unnamed",
        "--use-case",
        "-u",
        help="AI use-case identifier.",
    ),
    risk_class: str = typer.Option(
        "medium",
        "--risk-class",
        "-r",
        help="Risk class: low | medium | high.",
    ),
    lang: str = typer.Option(
        "en",
        "--lang",
        "-l",
        help="Output language: de | en.",
    ),
    affirm: Optional[str] = typer.Option(
        None,
        "--affirm",
        help="Comma-separated list of affirmed item IDs.",
    ),
    skip: Optional[str] = typer.Option(
        None,
        "--skip",
        help="Comma-separated list of skipped item IDs.",
    ),
    fmt: str = typer.Option(
        "markdown",
        "--format",
        "-f",
        help="Output format: markdown | json.",
    ),
    strict: bool = typer.Option(
        False,
        "--strict",
        help="Treat skipped gate-critical items as blocking (implied at --risk-class high).",
    ),
    output: Optional[str] = typer.Option(
        None,
        "--output",
        "-o",
        help="Write the report to this file instead of stdout.",
    ),
    evidence: Optional[str] = _evidence_option(),
    trust: Optional[str] = _trust_option(),
    require_evidence: bool = _require_evidence_option(),
) -> None:
    """Render an assessment report (Markdown or JSON) to stdout or a file.

    With --output the report is written to the given path; otherwise it is
    printed to stdout. The report includes use-case metadata, M1–M6 scores,
    gate readiness, and a per-item answers table.
    """
    lang = _validated(lang, validate_lang, lang)
    use_case = _validated(use_case, validate_use_case, lang)
    risk_class = _validated(risk_class, validate_risk_class, lang)
    fmt = _validated(fmt, validate_format, lang)
    out_path = _validated(output, validate_output_path, lang) if output is not None else None

    affirmed, skipped_set = _parse_answers(affirm, skip, lang)
    aff = _resolve_answers(affirmed, skipped_set, evidence, trust, require_evidence, lang)
    affirmed, skipped_set = aff.affirmed, aff.skipped

    scores = compute_scores(affirmed, skipped_set, risk_class)
    gate_results = evaluate_all_gates(affirmed, skipped_set, risk_class, strict)

    log_security_event(
        {
            "event": "iga-report-generated",
            "risk_class": risk_class,
            "format": fmt,
            "lang": lang,
            "to_file": out_path is not None,
        }
    )

    render = render_json if fmt == "json" else render_markdown
    report_text = render(
        use_case,
        risk_class,
        scores,
        gate_results,
        affirmed,
        skipped_set,
        lang,
        aff.provenance,
        aff.coverage,
        aff.asserted,
        aff.require_evidence,
    )

    if out_path is None:
        print(report_text)
        return

    # Refuse to write through a symlink: an attacker who can pre-plant a symlink
    # at the destination could otherwise redirect the write to a file outside
    # the intended target.
    if Path(out_path).is_symlink():
        err_console.print(f"[red]Error:[/red] {t('output_is_symlink', lang, path=out_path)}")
        raise typer.Exit(1)

    try:
        Path(out_path).write_text(report_text + "\n", encoding="utf-8")
    except OSError as exc:
        err_console.print(f"[red]Error:[/red] could not write report: {exc}")
        raise typer.Exit(1) from exc

    # typer.echo (not rich): avoids Rich markup interpretation of the user-supplied
    # path and line-wrapping that would split a long path across lines.
    typer.echo(t("report_written", lang, path=out_path), err=True)


@app.command()
def export(
    use_case: str = typer.Option("unnamed", "--use-case", "-u", help="AI use-case identifier."),
    risk_class: str = typer.Option(
        "medium", "--risk-class", "-r", help="Risk class: low|medium|high."
    ),
    lang: str = typer.Option("en", "--lang", "-l", help="Output language: de | en."),
    affirm: Optional[str] = typer.Option(
        None, "--affirm", help="Comma-separated affirmed item IDs."
    ),
    skip: Optional[str] = typer.Option(None, "--skip", help="Comma-separated skipped item IDs."),
    strict: bool = typer.Option(
        False, "--strict", help="Treat skipped gate-critical items as blocking."
    ),
    bundle: str = typer.Option(..., "--bundle", help="Output directory (or .zip with --zip)."),
    as_zip: bool = typer.Option(
        False, "--zip", help="Write a .zip archive instead of a directory."
    ),
    sign_key: Optional[str] = typer.Option(
        None,
        "--sign-key",
        help="HMAC seal key, inline. Least private — prefer --sign-key-file or $IGA_SIGN_KEY.",
    ),
    sign_key_file: Optional[str] = typer.Option(
        None,
        "--sign-key-file",
        help="File holding the HMAC seal key, keeping it off argv (also reads $IGA_SIGN_KEY).",
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Emit machine-readable JSON only."),
    evidence: Optional[str] = _evidence_option(),
    trust: Optional[str] = _trust_option(),
    require_evidence: bool = _require_evidence_option(),
) -> None:
    """Export a signed, audit-ready evidence pack (report + hash manifest) for an assessment."""
    lang = _validated(lang, validate_lang, lang)
    use_case = _validated(use_case, validate_use_case, lang)
    risk_class = _validated(risk_class, validate_risk_class, lang)
    bundle = _validated(bundle, validate_output_path, lang)
    seal_key = _resolve_sign_key(sign_key, sign_key_file, lang)
    affirmed, skipped_set = _parse_answers(affirm, skip, lang)
    aff = _resolve_answers(affirmed, skipped_set, evidence, trust, require_evidence, lang)
    affirmed, skipped_set = aff.affirmed, aff.skipped

    scores = compute_scores(affirmed, skipped_set, risk_class)
    gate_results = evaluate_all_gates(affirmed, skipped_set, risk_class, strict)
    render_args = (use_case, risk_class, scores, gate_results, affirmed, skipped_set, lang)
    marking = (aff.provenance, aff.coverage, aff.asserted, aff.require_evidence)
    report_md = render_markdown(*render_args, *marking)
    report_json = render_json(*render_args, *marking)

    try:
        out = bundle_mod.write_bundle(
            bundle,
            report_md=report_md,
            report_json=report_json,
            use_case=use_case,
            risk_class=risk_class,
            as_zip=as_zip,
            sign_key=seal_key,
            evidence=evidence_mod.evidence_block(aff),
        )
    except (OSError, bundle_mod.BundleError) as exc:
        err_console.print(f"[red]Error:[/red] could not write evidence pack: {exc}")
        raise typer.Exit(1) from exc

    log_security_event(
        {
            "event": "iga-export",
            "as_zip": as_zip,
            "signed": seal_key is not None,
            "require_evidence": require_evidence,
            "n_asserted_not_counted": len(aff.asserted),
            "lang": lang,
        }
    )
    if quiet:
        print(json.dumps({"bundle": str(out), "signed": seal_key is not None, "zip": as_zip}))
    else:
        console.print(f"[green]{t('export_written', lang, path=str(out))}[/green]")


@app.command(name="verify-bundle")
def verify_bundle(
    bundle: str = typer.Option(..., "--bundle", help="Evidence-pack directory or .zip to verify."),
    sign_key: Optional[str] = typer.Option(
        None,
        "--sign-key",
        help="HMAC seal key, inline. Least private — prefer --sign-key-file or $IGA_SIGN_KEY.",
    ),
    sign_key_file: Optional[str] = typer.Option(
        None,
        "--sign-key-file",
        help="File holding the HMAC seal key, keeping it off argv (also reads $IGA_SIGN_KEY).",
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Emit machine-readable JSON only."),
) -> None:
    """Verify an evidence pack: re-hash artifacts vs the manifest (and optional signature)."""
    bundle = _validated(bundle, validate_output_path, "en")
    seal_key = _resolve_sign_key(sign_key, sign_key_file, "en")
    try:
        report = bundle_mod.verify_bundle(bundle, sign_key=seal_key)
    except bundle_mod.BundleError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(1) from exc

    log_security_event({"event": "iga-verify-bundle", "ok": report["ok"]})
    if quiet:
        print(json.dumps(report))
    else:
        for name, ok in report["artifacts"].items():
            colour = "green" if ok else "red"
            mark = t("verify_evidence_ok", "en") if ok else t("verify_evidence_fail", "en")
            console.print(f"[{colour}]{mark}[/{colour}] {terminal_safe(name)}")
        if report["signature"] is not None:
            sig_ok = report["signature"]
            sig_label = t("verify_bundle_ok", "en") if sig_ok else t("verify_bundle_invalid", "en")
            console.print(f"[{'green' if sig_ok else 'red'}]{sig_label}[/]")
    if not report["ok"]:
        raise typer.Exit(1)


@app.command(name="content-list")
def content_list(
    lang: str = typer.Option("en", "--lang", "-l", help="Output language: de | en."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Emit machine-readable JSON only."),
) -> None:
    """List installed regulatory-content packs (built-in + external) with versions/hashes."""
    lang = _validated(lang, validate_lang, lang)
    try:
        packs = content_mod.load_packs()
    except content_mod.ContentError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(1) from exc

    summary = [
        {
            "framework_id": p.framework_id,
            "version": p.version,
            "mapping_kind": p.mapping_kind,
            "targets": len(p.target_order),
            "source": p.source,
            "content_hash": p.content_hash,
        }
        for p in packs.values()
    ]
    log_security_event({"event": "iga-content-list", "count": len(summary), "lang": lang})
    if quiet:
        print(json.dumps(summary))
    else:
        for s in summary:
            console.print(
                f"[bold]{s['framework_id']}[/bold] v{s['version']} "
                f"({s['mapping_kind']}-mapped, {s['targets']} targets, {s['source']}) "
                f"[dim]{s['content_hash'][:12]}[/dim]"
            )


@app.command(name="framework-gap")
def framework_gap(
    framework: str = typer.Option(
        ..., "--framework", help="Content-pack framework id (see content-list)."
    ),
    use_case: str = typer.Option("unnamed", "--use-case", "-u", help="AI use-case identifier."),
    risk_class: str = typer.Option(
        "medium", "--risk-class", "-r", help="Risk class: low|medium|high."
    ),
    lang: str = typer.Option("en", "--lang", "-l", help="Output language: de | en."),
    affirm: Optional[str] = typer.Option(
        None, "--affirm", help="Comma-separated affirmed item IDs."
    ),
    skip: Optional[str] = typer.Option(None, "--skip", help="Comma-separated skipped item IDs."),
    strict: bool = typer.Option(
        False, "--strict", help="Treat skipped gate-critical items as blocking."
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Emit machine-readable JSON only."),
    evidence: Optional[str] = _evidence_option(),
    trust: Optional[str] = _trust_option(),
    require_evidence: bool = _require_evidence_option(),
) -> None:
    """Coverage gap against any installed content pack (generic over the pack engine)."""
    lang = _validated(lang, validate_lang, lang)
    framework = _validated(framework, validate_use_case, lang)
    use_case = _validated(use_case, validate_use_case, lang)
    risk_class = _validated(risk_class, validate_risk_class, lang)
    affirmed, skipped_set = _parse_answers(affirm, skip, lang)
    aff = _resolve_answers(affirmed, skipped_set, evidence, trust, require_evidence, lang)
    affirmed, skipped_set = aff.affirmed, aff.skipped

    packs = content_mod.load_packs()
    pack = packs.get(framework)
    if pack is None:
        err_console.print(
            f"[red]Error:[/red] unknown framework '{framework}'. "
            f"Available: {', '.join(sorted(packs))}."
        )
        raise typer.Exit(1)

    gate_results = None
    if pack.mapping_kind == "gate":
        gate_results = evaluate_all_gates(affirmed, skipped_set, risk_class, strict)
    try:
        coverage = content_mod.evaluate_coverage(pack, affirmed, gate_results)
    except content_mod.ContentError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(1) from exc

    log_security_event({"event": "iga-framework-gap", "framework": framework, "lang": lang})
    if quiet:
        print(
            json.dumps(
                {
                    "framework_id": pack.framework_id,
                    "version": pack.version,
                    "content_hash": pack.content_hash,
                    "evidence": evidence_mod.evidence_block(aff),
                    "coverage": {
                        t: {
                            "status": c.status.value,
                            "name": pack.name(t, lang),
                            "satisfied": c.satisfied,
                            "total": c.total,
                            "outstanding": list(c.outstanding),
                        }
                        for t, c in coverage.items()
                    },
                }
            )
        )
    else:
        colour = {"covered": "green", "partial": "yellow", "gap": "red"}
        console.print(f"\n[bold]{pack.framework_id} v{pack.version}[/bold] — {use_case}\n")
        for item_id, c in coverage.items():
            col = colour.get(c.status.value, "white")
            line = (
                f"  {item_id:<4} {pack.name(item_id, lang):<34} [{col}]{c.status.value.upper():<8}[/{col}] "
                f"({c.satisfied}/{c.total})"
            )
            if c.outstanding:
                line += f"  — outstanding: {', '.join(c.outstanding)}"
            console.print(line)
        if aff.asserted:
            console.print(
                f"  [yellow]{t('asserted_label', lang)}: {', '.join(sorted(aff.asserted))}[/yellow]"
            )


@app.command(name="iso-gap")
def iso_gap(
    use_case: str = typer.Option(
        "unnamed",
        "--use-case",
        "-u",
        help="AI use-case identifier.",
    ),
    risk_class: str = typer.Option(
        "medium",
        "--risk-class",
        "-r",
        help="Risk class: low | medium | high.",
    ),
    lang: str = typer.Option(
        "en",
        "--lang",
        "-l",
        help="Output language: de | en.",
    ),
    affirm: Optional[str] = typer.Option(
        None,
        "--affirm",
        help="Comma-separated list of affirmed item IDs.",
    ),
    skip: Optional[str] = typer.Option(
        None,
        "--skip",
        help="Comma-separated list of skipped item IDs.",
    ),
    quiet: bool = typer.Option(
        False,
        "--quiet",
        "-q",
        help="Emit machine-readable JSON only.",
    ),
    evidence: Optional[str] = _evidence_option(),
    trust: Optional[str] = _trust_option(),
    require_evidence: bool = _require_evidence_option(),
) -> None:
    """Map assessment results to ISO/IEC 42001 clause-level coverage.

    Shows each ISO/IEC 42001 clause group (4–10 + Annex A) as covered, partial,
    or gap based on the affirmed checklist items, with the outstanding items per
    incompletely-covered clause. Skipped and denied items count as not affirmed.
    """
    lang = _validated(lang, validate_lang, lang)
    use_case = _validated(use_case, validate_use_case, lang)
    risk_class = _validated(risk_class, validate_risk_class, lang)

    affirmed, skipped_set = _parse_answers(affirm, skip, lang)
    aff = _resolve_answers(affirmed, skipped_set, evidence, trust, require_evidence, lang)

    coverage = evaluate_iso_coverage(aff.affirmed)
    gaps = [clause for clause, cov in coverage.items() if cov.status.value != "covered"]

    log_security_event(
        {
            "event": "iga-iso-gap",
            "risk_class": risk_class,
            "lang": lang,
            "gaps": gaps,
        }
    )

    if quiet:
        print(
            render_iso_json(use_case, risk_class, coverage, lang, evidence_mod.evidence_block(aff))
        )
    else:
        print_iso_coverage(console, use_case, risk_class, coverage, lang)
        if aff.asserted:
            console.print(
                f"  [yellow]{t('asserted_label', lang)}: {', '.join(sorted(aff.asserted))}[/yellow]"
            )


@app.command(name="euaiact-gap")
def euaiact_gap(
    use_case: str = typer.Option(
        "unnamed",
        "--use-case",
        "-u",
        help="AI use-case identifier.",
    ),
    risk_class: str = typer.Option(
        "high",
        "--risk-class",
        "-r",
        help="Risk class (EU AI Act obligations apply only to high-risk systems).",
    ),
    lang: str = typer.Option("en", "--lang", "-l", help="Output language: de | en."),
    affirm: Optional[str] = typer.Option(
        None, "--affirm", help="Comma-separated list of affirmed item IDs."
    ),
    skip: Optional[str] = typer.Option(
        None, "--skip", help="Comma-separated list of skipped item IDs."
    ),
    strict: bool = typer.Option(
        False,
        "--strict",
        help="Treat skipped gate-critical items as blocking (implied at high risk).",
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Emit machine-readable JSON only."),
    evidence: Optional[str] = _evidence_option(),
    trust: Optional[str] = _trust_option(),
    require_evidence: bool = _require_evidence_option(),
) -> None:
    """Map gate readiness to EU AI Act high-risk obligations (Art. 9–18, 72).

    Each article (Art. 9–18, 72) is shown OPEN / PARTIAL / BLOCKED based on the
    readiness of the gates that generate its evidence. Only meaningful for
    high-risk systems; exits with a warning for low/medium risk.
    """
    lang = _validated(lang, validate_lang, lang)
    use_case = _validated(use_case, validate_use_case, lang)
    risk_class = _validated(risk_class, validate_risk_class, lang)

    if risk_class != "high":
        err_console.print(f"[yellow]{t('euaiact_high_risk_only', lang)}[/yellow]")
        raise typer.Exit(1)

    affirmed, skipped_set = _parse_answers(affirm, skip, lang)
    aff = _resolve_answers(affirmed, skipped_set, evidence, trust, require_evidence, lang)
    gate_results = evaluate_all_gates(aff.affirmed, aff.skipped, risk_class, strict)
    coverage = evaluate_euaiact(gate_results)

    blocked = [a for a, cov in coverage.items() if cov.status == "BLOCKED"]
    log_security_event(
        {
            "event": "iga-euaiact-gap",
            "risk_class": risk_class,
            "lang": lang,
            "articles_blocked": blocked,
        }
    )

    if quiet:
        print(
            render_euaiact_json(
                use_case, risk_class, coverage, lang, evidence_mod.evidence_block(aff)
            )
        )
    else:
        print_euaiact(console, use_case, risk_class, coverage, lang)
        if aff.asserted:
            console.print(
                f"  [yellow]{t('asserted_label', lang)}: {', '.join(sorted(aff.asserted))}[/yellow]"
            )


@app.command(name="list")
def list_assessments(
    lang: str = typer.Option("en", "--lang", "-l", help="Output language: de | en."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Emit machine-readable JSON only."),
) -> None:
    """List saved assessments from the local store (~/.iga/assessments.db)."""
    lang = _validated(lang, validate_lang, lang)
    assessments = store.list_assessments()
    log_security_event({"event": "iga-list", "count": len(assessments), "lang": lang})

    if quiet:
        print(render_saved_list_json(assessments))
    else:
        print_saved_list(console, assessments, lang)


@app.command()
def portfolio(
    lang: str = typer.Option("en", "--lang", "-l", help="Output language: de | en."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Emit machine-readable JSON only."),
) -> None:
    """Aggregate saved assessments into a portfolio view (M1–M6 + blocked gates).

    Uses the most recent saved assessment per use case.
    """
    lang = _validated(lang, validate_lang, lang)
    summary = store.portfolio_summary()
    log_security_event(
        {"event": "iga-portfolio", "use_case_count": summary["use_case_count"], "lang": lang}
    )

    if quiet:
        print(render_portfolio_json(summary, lang))
    else:
        print_portfolio(console, summary, lang)


@app.command()
def delete(
    use_case: str = typer.Option(
        ...,
        "--use-case",
        "-u",
        help="Use case whose saved assessments will be hard-deleted.",
    ),
    lang: str = typer.Option("en", "--lang", "-l", help="Output language: de | en."),
) -> None:
    """Hard-delete all saved assessments for a use case (no soft-delete log)."""
    lang = _validated(lang, validate_lang, lang)
    use_case = _validated(use_case, validate_use_case, lang)

    removed = store.delete_use_case(use_case)
    log_security_event({"event": "iga-delete", "removed": removed, "lang": lang})

    if removed:
        console.print(f"[green]{t('delete_done', lang, count=removed, use_case=use_case)}[/green]")
    else:
        err_console.print(f"[yellow]{t('delete_none', lang, use_case=use_case)}[/yellow]")


@app.command()
def trend(
    use_case: str = typer.Option(
        ...,
        "--use-case",
        "-u",
        help="Use case to trend (needs >=2 saved assessments).",
    ),
    from_date: Optional[str] = typer.Option(
        None,
        "--from",
        help="Window start date YYYY-MM-DD (compare first vs last in window).",
    ),
    to_date: Optional[str] = typer.Option(
        None,
        "--to",
        help="Window end date YYYY-MM-DD.",
    ),
    lang: str = typer.Option("en", "--lang", "-l", help="Output language: de | en."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Emit machine-readable JSON only."),
) -> None:
    """Show the maturity delta between two saved assessments of a use case.

    Without a date window, compares the two most recent runs. With --from/--to,
    compares the first and last saved assessment in the inclusive date window.
    """
    lang = _validated(lang, validate_lang, lang)
    use_case = _validated(use_case, validate_use_case, lang)
    from_date = _validated(from_date, validate_date, lang) if from_date is not None else None
    to_date = _validated(to_date, validate_date, lang) if to_date is not None else None

    assessments = store.assessments_for_use_case(use_case)
    try:
        earlier, later = select_trend_pair(assessments, from_date, to_date)
    except TrendError:
        err_console.print(f"[yellow]{t('trend_insufficient', lang, use_case=use_case)}[/yellow]")
        raise typer.Exit(1)

    result = compute_trend(earlier, later)
    log_security_event(
        {
            "event": "iga-trend",
            "overall_delta": result.overall_delta,
            "lang": lang,
        }
    )

    if quiet:
        print(render_trend_json(result, lang))
    else:
        print_trend(console, result, lang)
