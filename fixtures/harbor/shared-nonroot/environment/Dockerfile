FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN useradd --create-home agent && install -d -o agent -g agent /app
COPY --chown=agent:agent stock.csv /app/
WORKDIR /app
