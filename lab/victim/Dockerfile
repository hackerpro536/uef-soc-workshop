FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server python3 \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && ssh-keygen -A
COPY app.py entrypoint.sh /lab/
RUN chmod +x /lab/entrypoint.sh
EXPOSE 22 80
CMD ["/lab/entrypoint.sh"]
