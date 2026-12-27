# Third-party materials

The Apache-2.0 grant in LICENSE covers the project code. Third-party packages retain their respective licenses. Cloud and service names identify compatible services. No vendor endorsement is implied.

- The source distribution references Python libraries in requirements.txt and development tools in requirements-dev.txt. Installed wheels supply their own license files.
- The console dependencies and their license identifiers are listed in web/package-lock.json. The application uses system fonts and locally defined geometric provider markers.
- The Lambda image uses the AWS Python runtime and uv. Terraform downloads the providers pinned by the Terraform lockfile.
- Before distributing images, archives or bundled browser assets, collect license texts and applicable notices for the exact artifacts. This source release does not include those binaries.
