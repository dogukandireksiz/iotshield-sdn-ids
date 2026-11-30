# Container for the IoTShield Streamlit demo (not for the notebooks, which need the full datasets).
# Build and run: docker compose up --build   then open http://localhost:8501
FROM python:3.14-slim

# LightGBM needs the OpenMP runtime, which the slim image does not include
RUN apt-get update \
    && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /iotshield

# Install packages first, so code changes do not trigger a reinstall
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Only the files the demo needs are copied (see .dockerignore)
COPY . .

EXPOSE 8501

CMD ["streamlit", "run", "app/app.py", \
     "--server.address=0.0.0.0", "--server.port=8501", \
     "--server.headless=true", "--browser.gatherUsageStats=false"]
