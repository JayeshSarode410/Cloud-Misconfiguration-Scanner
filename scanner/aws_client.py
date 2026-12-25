"""Opens a connection to real AWS or to the simulated demo account."""

import os
from contextlib import contextmanager
from unittest.mock import patch

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from scanner.engine import ScanResult, run_scan

DEFAULT_REGION = "us-east-1"


class ConnectionFailed(Exception):
    """AWS could not be reached or rejected the credentials."""


def scan(mode: str, profile: str | None = None) -> ScanResult:
    """Connect in the given mode ("demo" or "aws"), run all checks, and disconnect.

    Demo mode redirects every AWS call in this process while it is active, so never
    run a demo scan and a real scan at the same time.
    """
    connect = _demo_session() if mode == "demo" else _aws_session(profile)
    with connect as session:
        try:
            account_id = session.client("sts").get_caller_identity()["Account"]
        except (ClientError, BotoCoreError) as error:
            raise ConnectionFailed(f"Could not connect to AWS: {error}") from error
        return run_scan(session, account_id, mode)


@contextmanager
def _aws_session(profile: str | None):
    try:
        session = boto3.Session(profile_name=profile)
        if not session.region_name:
            session = boto3.Session(profile_name=profile, region_name=DEFAULT_REGION)
    except BotoCoreError as error:
        raise ConnectionFailed(f"Could not connect to AWS: {error}") from error
    yield session


@contextmanager
def _demo_session():
    # Imported here so that real scans do not need Moto.
    from moto import mock_aws

    from demo.seed import fill_moto_gaps, seed

    with patch.dict(os.environ):
        # Ignore the user's own AWS setup entirely.
        for name in [n for n in os.environ if n.startswith("AWS_")]:
            del os.environ[name]
        os.environ["AWS_CONFIG_FILE"] = os.devnull
        os.environ["AWS_SHARED_CREDENTIALS_FILE"] = os.devnull
        # Moto's sample machine images bring along hundreds of unrelated snapshots.
        os.environ["MOTO_EC2_LOAD_DEFAULT_AMIS"] = "false"
        with mock_aws(config={"iam": {"load_aws_managed_policies": True}}):
            session = boto3.Session(
                aws_access_key_id="demo",
                aws_secret_access_key="demo",
                region_name=DEFAULT_REGION,
            )
            fill_moto_gaps(session)
            seed(session)
            yield session
