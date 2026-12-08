"""Pass a prepared Dockerfile image through Harbor's prebuilt-image path."""

from harbor.environments.docker.docker import DockerEnvironment


class PrebuiltTaskImage(DockerEnvironment):
    def __init__(self, *, task_env_config, image_id, **kwargs):
        super().__init__(
            task_env_config=task_env_config.model_copy(update={"docker_image": image_id}),
            **kwargs,
        )
