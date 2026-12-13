FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap hydra curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY attack.sh passwords.txt /lab/
RUN chmod +x /lab/attack.sh
ENTRYPOINT ["/lab/attack.sh"]
CMD ["all"]
