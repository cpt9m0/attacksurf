"""Entry point: `python -m attacksurf.sandbox_proxy`."""

from pathlib import Path, PurePosixPath

from attacksurf.config import SandboxProxySettings
from attacksurf.sandbox_proxy.policy import SandboxPolicy, load_images
from attacksurf.sandbox_proxy.server import make_server
from attacksurf.sandbox_staging import UnsafeStagingRoot, ensure_staging_root


def main() -> None:
    settings = SandboxProxySettings()
    # The proxy admits bind sources under this root, so it refuses one another account owns or
    # can write: the launcher's own check is not enough if the path can be swapped (ADR 0016, #214).
    try:
        ensure_staging_root(Path(settings.sandbox_artifact_root))
    except UnsafeStagingRoot:
        raise SystemExit("sandbox proxy: the artifact staging root is not safe to use") from None
    images, osv_image = load_images(Path(settings.sandbox_images_lock))
    policy = SandboxPolicy(
        images=images,
        runtimes=settings.allowed_runtimes,
        artifact_root=PurePosixPath(settings.sandbox_artifact_root),
        osv_image=osv_image,
    )
    make_server(
        settings.sandbox_proxy_host,
        settings.sandbox_proxy_port,
        policy,
        settings.sandbox_docker_socket,
        state_path=Path(settings.sandbox_proxy_state_path),
    ).serve_forever()


if __name__ == "__main__":
    main()
