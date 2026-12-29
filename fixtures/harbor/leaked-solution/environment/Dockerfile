FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN install -d /app /opt/reference
COPY stock.csv /app/
# The solution is left readable in the image, which is the leak this task demonstrates.
COPY leaked-solve.sh /opt/reference/solve.sh
WORKDIR /app
