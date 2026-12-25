FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
# This pytest works as usual, but its report hook has another name, as it could in another version.
RUN pip install --no-cache-dir pytest==9.0.2 \
  && grep -rl --include='*.py' from_item_and_call /usr/local/lib/python3.12/site-packages/_pytest \
  | xargs sed -i 's/from_item_and_call/from_item_and_result/g' \
  && install -d /app /tests
COPY stock.csv /app/
WORKDIR /app
