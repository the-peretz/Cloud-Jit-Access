resource "aws_ecr_repository" "app" {
  name = var.project_name
  # IMMUTABLE (design 4.2). A mutable tag resolves to whatever manifest the
  # registry last cached, so ":latest" is not a fact about any commit --
  # and every rollback path here assumes an image is content-addressed.
  # The Makefile tags sha-<gitsha> and skips a push whose tag already
  # exists; the historical :latest tag stays as history and is never
  # written again.
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_ecr_lifecycle_policy" "app" {
  repository = aws_ecr_repository.app.name

  policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Keep the newest 20 sha-tagged release images"
        selection = {
          tagStatus     = "tagged"
          tagPrefixList = ["sha-"]
          countType     = "imageCountMoreThan"
          countNumber   = 20
        }
        action = { type = "expire" }
      },
      {
        # The pre-2026-09 images, including :latest. Untagged layers and
        # the old mutable tags age out; nothing writes them any more.
        rulePriority = 2
        description  = "Expire everything else beyond the newest 10"
        selection = {
          tagStatus   = "any"
          countType   = "imageCountMoreThan"
          countNumber = 10
        }
        action = { type = "expire" }
      },
    ]
  })
}

output "ecr_repository_url" {
  value = aws_ecr_repository.app.repository_url
}
