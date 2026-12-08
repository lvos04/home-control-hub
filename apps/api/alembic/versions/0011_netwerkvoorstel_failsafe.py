"""Fail-safe bij DNS-voorstellen (terugdraaiplan, terugvaltermijn, vorige stand) en een bredere coverage-kolom.

``alleen_dns_via_adguard`` (22 tekens) paste niet in de kolom van 20 tekens, terwijl het CHECK het wel toestaat."""

import sqlalchemy as sa
from alembic import context, op
from sqlalchemy.dialects import postgresql

from integrations.migrations import BackupError

COVERAGE_CHECK = "coverage IN ('alleen_dns_via_adguard','onvolledig','onbekend')"
CK = "coverage"  # de naamconventie maakt er ck_network_dns_query_aggregate_coverage van

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint(op.f(f"ck_network_dns_query_aggregate_{CK}"), "network_dns_query_aggregate", type_="check")
    op.alter_column(
        "network_dns_query_aggregate",
        "coverage",
        type_=sa.String(30),
        existing_type=sa.String(20),
        existing_nullable=False,
    )
    op.create_check_constraint(CK, "network_dns_query_aggregate", COVERAGE_CHECK)
    # alleen nullable kolommen erbij: bestaande rijen en gegevens blijven ongemoeid
    op.add_column(
        "network_policy_change",
        sa.Column(
            "block_rule_id", sa.Uuid(), sa.ForeignKey("network_block_rule.id", ondelete="SET NULL"), nullable=True
        ),
    )
    op.add_column("network_policy_change", sa.Column("rollback_plan", sa.Text(), nullable=True))
    op.add_column("network_policy_change", sa.Column("rollback_ttl_s", sa.Integer(), nullable=True))
    op.add_column("network_policy_change", sa.Column("previous_state", postgresql.JSONB(), nullable=True))


def check_downgrade(connection: sa.Connection) -> bool:
    """Terugmigreren verwijdert terugdraaiplannen, vorige standen en DNS-samenvattingen met een lange coverage-waarde:
    eerst archiveren als die er zijn (ook zonder één voorstel)."""
    return bool(
        connection.scalar(
            sa.text(
                "SELECT EXISTS (SELECT 1 FROM network_policy_change WHERE rollback_plan IS NOT NULL)"
                " OR EXISTS (SELECT 1 FROM network_dns_query_aggregate WHERE length(coverage) > 20)"
            )
        )
    )


def downgrade() -> None:
    if context.is_offline_mode():
        raise BackupError(
            "Controleer vóór terugmigratie of er DNS-voorstellen met een terugdraaiplan of DNS-samenvattingen zijn."
        )
    op.execute("LOCK TABLE network_policy_change, network_dns_query_aggregate IN SHARE MODE")
    if check_downgrade(op.get_bind()):
        backup = context.config.attributes.get("backup_before_downgrade")
        if backup is None:
            raise BackupError(
                "Gebruik 'integrations migrate --down' om de terugdraaiplannen en DNS-samenvattingen vooraf te archiveren."
            )
        backup(revision, op.get_bind())
    # afgeleide samenvattingen met een lange coverage-waarde passen niet terug in 20 tekens; ze zijn hierboven gearchiveerd
    op.execute("DELETE FROM network_dns_query_aggregate WHERE length(coverage) > 20")
    op.drop_constraint(op.f(f"ck_network_dns_query_aggregate_{CK}"), "network_dns_query_aggregate", type_="check")
    op.alter_column(
        "network_dns_query_aggregate",
        "coverage",
        type_=sa.String(20),
        existing_type=sa.String(30),
        existing_nullable=False,
    )
    op.create_check_constraint(CK, "network_dns_query_aggregate", COVERAGE_CHECK)
    for col in ("previous_state", "rollback_ttl_s", "rollback_plan", "block_rule_id"):
        op.drop_column("network_policy_change", col)
