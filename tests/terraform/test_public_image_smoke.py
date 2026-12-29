"""Only publish the image after the import smoke passes."""

from tests.terraform._hcl import REPO_ROOT


def test_publication_runs_the_image_smoke_before_push():
    workflow = (REPO_ROOT / ".github/workflows/image.yml").read_text()
    assert workflow.index("docker build") < workflow.index("image_smoke") < workflow.index("configure-aws-credentials")
    assert workflow.index("configure-aws-credentials") < workflow.index("docker push")
