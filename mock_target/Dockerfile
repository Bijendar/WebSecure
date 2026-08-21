FROM python:3.10-slim

WORKDIR /app

RUN pip install --no-cache-dir Flask

COPY . .

EXPOSE 8080

CMD ["python", "app.py"]
