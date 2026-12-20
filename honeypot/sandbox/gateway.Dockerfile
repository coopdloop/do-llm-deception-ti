# Starts the sandboxes. It is given control of Docker, so it holds nothing else.
FROM python:3.14-alpine
RUN apk add --no-cache docker-cli
COPY gateway.py /gateway.py
ENV HOME=/tmp
CMD ["python", "-I", "-u", "/gateway.py"]
