import boto3
import pytest
from moto import mock_aws

from demo.seed import fill_moto_gaps


@pytest.fixture
def session(monkeypatch):
    """A boto3 session connected to a fresh, simulated AWS account.

    The fake credentials make sure a test can never reach a real account.
    """
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("MOTO_EC2_LOAD_DEFAULT_AMIS", "false")
    # Loading AWS managed policies lets tests attach AdministratorAccess.
    with mock_aws(config={"iam": {"load_aws_managed_policies": True}}):
        session = boto3.Session(region_name="us-east-1")
        fill_moto_gaps(session)
        yield session
