FROM eclipse-temurin:17-jdk
WORKDIR /app
COPY . .
RUN chmod +x run.sh && ./run.sh demo >/tmp/agentvc-smoke-test.json
EXPOSE 8080
CMD ["./run.sh", "server"]
