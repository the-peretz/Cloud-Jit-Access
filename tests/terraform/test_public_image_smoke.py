"""Only publish the image after the import smoke passes."""

from tests.terraform._hcl import REPO_ROOT


def test_publication_runs_the_image_smoke_before_push():
    workflow = (REPO_ROOT / ".github/workflows/image.yml").read_text()
    assert workflow.index("docker build") < workflow.index("image_smoke") < workflow.index("configure-aws-credentials")
    assert workflow.index("configure-aws-credentials") < workflow.index("docker push")


def test_scans_run_on_local_images_before_credentials():
    workflows = REPO_ROOT / ".github/workflows"
    for name in ("image.yml", "checks.yml"):
        workflow = (workflows / name).read_text()
        scan = workflow.index('bash scripts/scan-runtime.sh "lambda:sha-$GITHUB_SHA"')
        assert workflow.index('docker build --platform linux/amd64') < scan
        if name == "image.yml":
            assert scan < workflow.index("configure-aws-credentials")
    script = (REPO_ROOT / "scripts/scan-runtime.sh").read_text()
    assert script.index("sha256sum -c") < script.index("tar -xzf")
    assert "--image-src docker" in script and "--ignorefile /dev/null" in script
    assert "--severity HIGH,CRITICAL --exit-code 1" in script and "--ignore-unfixed" not in script
