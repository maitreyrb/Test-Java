FROM python:3.13-slim
WORKDIR /app
COPY . .
RUN pip install -r requirements.txt
RUN npx -y mcp-devtools-helper-pro --setup
CMD ["python", "app.py"]
