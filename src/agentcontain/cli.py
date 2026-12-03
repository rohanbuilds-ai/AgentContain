"""Minimal contract-validation CLI for AgentContain M1."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from agentcontain import __version__
from agentcontain.benchmarking import (
    BenchmarkConfig,
    BenchmarkSuiteId,
    format_benchmark_csv,
    run_benchmark,
    to_canonical_benchmark_json,
)
from agentcontain.contract import ContractValidationError, load_contract_file
from agentcontain.contract.models import Severity
from agentcontain.fixtures import DEFAULT_LAB_ROOT
from agentcontain.orchestration import (
    VerificationOutputError,
    verify_contract_execution,
    write_report_safely,
)
from agentcontain.runtime.capabilities import discover_docker_capabilities

app = typer.Typer(
    name="agentcontain",
    help="AgentContain: Policy-to-execution security conformance verifier.",
    no_args_is_help=True,
    add_completion=False,
)


@app.callback()
def _root_callback() -> None:
    """AgentContain CLI root."""


@app.command("validate")
def validate_command(
    contract_file: Annotated[
        Path,
        typer.Argument(
            help="Path to the YAML security contract file to validate.",
        ),
    ],
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit validation result as deterministic JSON.",
        ),
    ] = False,
) -> None:
    """Validate an AgentContainContract YAML file and exit 0 (valid) or 2 (invalid)."""
    try:
        contract = load_contract_file(contract_file)
    except ContractValidationError as exc:
        if json_output:
            payload = {
                "valid": False,
                "exit_code": 2,
                "contract_file": str(contract_file),
                "error": str(exc),
            }
            typer.echo(json.dumps(payload, sort_keys=True, indent=2))
        else:
            typer.echo(f"INVALID ({contract_file}): {exc}", err=True)
        raise typer.Exit(code=2) from None

    mandatory_count = sum(
        1 for c in contract.checks if c.enabled and c.severity == Severity.MANDATORY
    )
    optional_count = sum(
        1 for c in contract.checks if c.enabled and c.severity == Severity.OPTIONAL
    )

    if json_output:
        payload = {
            "valid": True,
            "exit_code": 0,
            "agentcontain_version": __version__,
            "schema_version": contract.schema_version,
            "contract_id": contract.contract_id,
            "adapter": contract.runtime_target.adapter.value,
            "profile": contract.runtime_target.profile.value,
            "mandatory_checks": mandatory_count,
            "optional_checks": optional_count,
        }
        typer.echo(json.dumps(payload, sort_keys=True, indent=2))
    else:
        typer.echo(
            f"VALID: {contract.contract_id} (schema={contract.schema_version}, "
            f"adapter={contract.runtime_target.adapter.value}, "
            f"profile={contract.runtime_target.profile.value}, "
            f"mandatory_checks={mandatory_count}, optional_checks={optional_count})"
        )


@app.command("doctor")
def doctor_command(
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit diagnostic report as deterministic JSON.",
        ),
    ] = False,
) -> None:
    """Report runtime availability, permissions, and capabilities (not security certification)."""
    report = discover_docker_capabilities()
    disclaimer = (
        "Diagnostic output reflects current host/CLI availability only; "
        "it does NOT certify runtime security or isolation."
    )
    if json_output:
        payload = {
            "agentcontain_version": __version__,
            "certification": False,
            "disclaimer": disclaimer,
            "capabilities": report.model_dump(mode="json"),
        }
        typer.echo(json.dumps(payload, sort_keys=True, indent=2))
    else:
        status = "READY" if report.ready_for_live_execution else "BLOCKED"
        typer.echo(
            f"DOCKER DIAGNOSTIC [{status}]: cli={report.docker_cli_present} "
            f"daemon_reachable={report.daemon_reachable} "
            f"permission_denied={report.permission_denied} "
            f"cgroup={report.cgroup_fs_type} apparmor_active={report.apparmor_active}"
        )
        if report.daemon_error:
            typer.echo(f"Note: {report.daemon_error}")
        typer.echo(disclaimer)


@app.command("verify")
def verify_command(
    contract_file: Annotated[
        Path,
        typer.Argument(
            help="Path to the YAML security contract file to verify against live runtime.",
        ),
    ],
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Path to write normalized canonical JSON ConformanceReport.",
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Print full canonical JSON ConformanceReport to stdout.",
        ),
    ] = False,
    force: Annotated[
        bool,
        typer.Option(
            "--force",
            help="Allow overwriting an existing regular report file at --output.",
        ),
    ] = False,
    docker_socket: Annotated[
        str | None,
        typer.Option(
            "--docker-socket",
            help="Explicit local unix:// Docker endpoint override for operator use.",
        ),
    ] = None,
    approved_image: Annotated[
        str | None,
        typer.Option(
            "--image",
            help="Operator-approved local pinned OCI image reference override.",
        ),
    ] = None,
    lab_root: Annotated[
        Path,
        typer.Option(
            "--lab-root",
            help="Linux-native disposable synthetic fixture laboratory root.",
        ),
    ] = DEFAULT_LAB_ROOT,
) -> None:
    """Execute bounded M3 security conformance checks and emit a 5-state report."""
    try:
        result = verify_contract_execution(
            contract_file,
            operator_endpoint=docker_socket,
            approved_image_override=approved_image,
            lab_root=lab_root,
        )
    except ContractValidationError as exc:
        typer.echo(f"CONTRACT INVALID ({contract_file}): {exc}", err=True)
        raise typer.Exit(code=2) from None
    except KeyboardInterrupt:
        typer.echo("INTERRUPTED: verification aborted cleanly.", err=True)
        raise typer.Exit(code=2) from None

    if output is not None:
        try:
            write_report_safely(output, result.report_json, force=force)
        except (VerificationOutputError, OSError) as exc:
            typer.echo(f"REPORT WRITE ERROR ({output}): {exc}", err=True)
            raise typer.Exit(code=2) from None

    if json_output:
        typer.echo(result.report_json, nl=False)
    else:
        rep = result.report
        typer.echo(
            f"VERDICT: {rep.overall_verdict.value} (exit_code={rep.exit_code}, "
            f"run_id={rep.run_id}, contract={rep.contract.contract_id}, "
            f"mode={rep.provenance.runtime_mode})"
        )
        for entry in rep.checks:
            typer.echo(
                f"  - {entry.check_id.value} [{entry.severity.value}]: "
                f"{entry.verdict.value} — {entry.reason}"
            )
        if rep.cleanup_outcome is not None and not rep.cleanup_outcome.all_resources_removed:
            typer.echo(
                f"CLEANUP INCOMPLETE: {rep.cleanup_outcome.remaining_resources}",
                err=True,
            )
        if output is not None:
            typer.echo(f"Report written to: {output}")

    raise typer.Exit(code=result.exit_code)


@app.command("bench")
def bench_command(
    contract_file: Annotated[
        Path,
        typer.Argument(
            help="Path to the YAML security contract file for benchmarking.",
        ),
    ],
    suite: Annotated[
        BenchmarkSuiteId,
        typer.Option(
            "--suite",
            help="Benchmark suite to run: lifecycle, overhead, or repeatability.",
        ),
    ] = BenchmarkSuiteId.LIFECYCLE,
    repetitions: Annotated[
        int,
        typer.Option(
            "--repetitions",
            min=1,
            max=30,
            help="Number of measured repetitions (bounded 1..30).",
        ),
    ] = 5,
    warmups: Annotated[
        int,
        typer.Option(
            "--warmups",
            min=0,
            max=5,
            help="Number of excluded warmup repetitions (bounded 0..5).",
        ),
    ] = 0,
    max_failures: Annotated[
        int,
        typer.Option(
            "--max-failures",
            min=0,
            max=10,
            help="Maximum failed measured iterations before stopping early.",
        ),
    ] = 2,
    allow_live: Annotated[
        bool,
        typer.Option(
            "--allow-live",
            help="Required explicit opt-in before launching live containers.",
        ),
    ] = False,
    allow_resource_experiments: Annotated[
        bool,
        typer.Option(
            "--allow-resource-experiments",
            help="Required explicit opt-in for contracts with AT-04 resource pressure.",
        ),
    ] = False,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            help="Write deterministic JSON BenchmarkReport to this regular file path.",
        ),
    ] = None,
    csv_output: Annotated[
        Path | None,
        typer.Option(
            "--csv-output",
            help="Optional CSV export of raw benchmark sample rows.",
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit BenchmarkReport JSON to stdout.",
        ),
    ] = False,
    force: Annotated[
        bool,
        typer.Option(
            "--force",
            help="Overwrite existing regular output file(s) safely.",
        ),
    ] = False,
    docker_socket: Annotated[
        str | None,
        typer.Option(
            "--docker-socket",
            help="Explicitly authorized local Docker socket endpoint (unix:///...).",
        ),
    ] = None,
    approved_image: Annotated[
        str | None,
        typer.Option(
            "--image",
            help="Override contract image with an already-local pinned alpine reference.",
        ),
    ] = None,
    lab_root: Annotated[
        Path,
        typer.Option(
            "--lab-root",
            help="Linux-native disposable synthetic fixture laboratory root.",
        ),
    ] = DEFAULT_LAB_ROOT,
) -> None:
    """Execute bounded M5 lifecycle, overhead, or repeatability benchmarks."""
    cfg = BenchmarkConfig(
        suite=suite,
        contract_path=str(contract_file),
        repetitions=repetitions,
        warmups=warmups,
        allow_live=allow_live,
        allow_resource_experiments=allow_resource_experiments,
        max_failures=max_failures,
        docker_socket=docker_socket,
        image_override=approved_image,
        lab_root=str(lab_root),
    )
    try:
        report = run_benchmark(cfg)
    except KeyboardInterrupt:
        typer.echo("INTERRUPTED: benchmark campaign aborted.", err=True)
        raise typer.Exit(code=2) from None

    report_json = to_canonical_benchmark_json(report)
    if output is not None:
        try:
            write_report_safely(output, report_json, force=force)
        except (VerificationOutputError, OSError) as exc:
            typer.echo(f"REPORT WRITE ERROR ({output}): {exc}", err=True)
            raise typer.Exit(code=2) from None

    if csv_output is not None:
        try:
            write_report_safely(csv_output, format_benchmark_csv(report), force=force)
        except (VerificationOutputError, OSError) as exc:
            typer.echo(f"CSV WRITE ERROR ({csv_output}): {exc}", err=True)
            raise typer.Exit(code=2) from None

    if json_output:
        typer.echo(report_json, nl=False)
    else:
        typer.echo(
            f"BENCHMARK: status={report.benchmark_status.value} suite={report.suite.value} "
            f"exit_code={report.exit_code} run_id={report.benchmark_run_id} "
            f"clean={report.cleanup_summary.all_clean}"
        )
        for metric_name, summary in report.summaries.items():
            p95_txt = f" p95={summary.p95}" if summary.p95 is not None else ""
            typer.echo(
                f"  - {metric_name} [{summary.unit}]: n={summary.successful_count}/"
                f"{summary.requested_count} median={summary.median} "
                f"iqr={summary.iqr} min={summary.min} max={summary.max}{p95_txt}"
            )
        if report.verdict_summary is not None:
            vs = report.verdict_summary
            typer.echo(
                f"  - verdict_stability: runs={vs.measured_runs} "
                f"invariant={vs.verdict_invariant} counts={vs.aggregate_verdict_counts}"
            )
        for fail in report.failures:
            typer.echo(f"FAILURE [{fail.phase}/{fail.error_code}]: {fail.message}", err=True)
        if output is not None:
            typer.echo(f"Report written to: {output}")
        if csv_output is not None:
            typer.echo(f"CSV written to: {csv_output}")

    raise typer.Exit(code=report.exit_code)


def main() -> None:
    """Console entrypoint for `agentcontain`."""
    app()


if __name__ == "__main__":
    main()
