"""VPN- en tunnelbewaking (S-P5-34): status, sleutelverloop en publieke doelen bij peers en tunnels.

Alleen nieuwe kolommen met een standaardwaarde; bestaande rijen blijven ongemoeid."""

import sqlalchemy as sa
from alembic import context, op
from sqlalchemy.dialects import postgresql

from integrations.migrations import BackupError

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None

PEER_COLS = ("status", "key_expires_at", "tailnet_address", "expiry_warned")
TUNNEL_COLS = ("public_targets", "expiry_warned")


def upgrade() -> None:
    op.add_column("network_vpn_peer", sa.Column("status", sa.String(20), nullable=False, server_default="unknown"))
    op.add_column("network_vpn_peer", sa.Column("key_expires_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("network_vpn_peer", sa.Column("tailnet_address", sa.String(64), nullable=True))
    op.add_column("network_vpn_peer", sa.Column("expiry_warned", sa.Boolean(), nullable=False, server_default="false"))
    op.add_column(
        "network_tunnel_health",
        sa.Column("public_targets", postgresql.JSONB(), nullable=False, server_default="[]"),
    )
    op.add_column(
        "network_tunnel_health", sa.Column("expiry_warned", sa.Boolean(), nullable=False, server_default="false")
    )


def check_downgrade(connection: sa.Connection) -> bool:
    """Terugmigreren verwijdert peerstatus, sleutelverloop en publieke doelen: eerst archiveren als er gegevens zijn."""
    return bool(
        connection.scalar(
            sa.text("SELECT EXISTS (SELECT 1 FROM network_vpn_peer) OR EXISTS (SELECT 1 FROM network_tunnel_health)")
        )
    )


def downgrade() -> None:
    if context.is_offline_mode():
        raise BackupError("Controleer vóór terugmigratie of er VPN-peers of tunnelwaarnemingen zijn.")
    op.execute("LOCK TABLE network_vpn_peer, network_tunnel_health IN SHARE MODE")
    if check_downgrade(op.get_bind()):
        backup = context.config.attributes.get("backup_before_downgrade")
        if backup is None:
            raise BackupError("Gebruik 'integrations migrate --down' om VPN-peers en tunnelwaarnemingen te archiveren.")
        backup(revision, op.get_bind())
    for col in TUNNEL_COLS:
        op.drop_column("network_tunnel_health", col)
    for col in PEER_COLS:
        op.drop_column("network_vpn_peer", col)
