# Keep the pinned scanner isolated from the repository during the build.
FROM zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f AS scanner
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk --no-cache upgrade && apk --no-cache add git
COPY --from=scanner /usr/bin/gitleaks /usr/bin/gitleaks
USER 65534:65534
ENTRYPOINT ["/usr/bin/gitleaks"]
