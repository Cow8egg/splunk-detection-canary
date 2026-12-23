FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b
RUN apk upgrade --no-cache \
    && python3 -m pip uninstall -y setuptools pip \
    && rm -rf /usr/local/lib/python3.15/ensurepip
WORKDIR /app
COPY --chmod=0644 canary/*.py ./canary/
COPY --chmod=0644 splunk/dispatch_monitor/default/savedsearches.conf ./splunk/dispatch_monitor/default/
RUN find /app -type d -exec chmod 0755 {} +
USER 10001:10001
ENTRYPOINT ["python3", "-B", "-m", "canary"]
CMD ["demo"]
