FROM python:3.10-slim

# Install system dependencies needed for PDF font rendering
RUN apt-get update && apt-get install -y --no-install-recommends \
    fontconfig \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python requirements
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source code
COPY . .

# Create directory for persisted database
RUN mkdir -p /app/data

EXPOSE 5000

# Run the Flask app
CMD ["python", "run.py"]
