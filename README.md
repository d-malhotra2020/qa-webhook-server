# QA Webhook Server - Unlimited Endpoints

A modern, scalable webhook testing server designed for QA teams to simulate various response scenarios and edge cases.

## ⚠️ Security Notice

**This tool is designed for internal testing environments only.** Before deploying to production or public environments, implement proper authentication, rate limiting, and security headers.

## Features

- ✅ **Unlimited Dynamic Endpoints**: Create thousands of webhook endpoints on-demand
- ✅ **Advanced Response Control**: Randomness, timeouts, payload-based responses  
- ✅ **Edge Case Testing**: Network conditions, intermittent failures, circuit breakers
- ✅ **Modern Dashboard**: Glass-morphism UI with real-time analytics
- ✅ **GRACE Testing Presets**: Quick configuration for common testing scenarios
- ✅ **Comprehensive Logging**: Request tracking with payload capture
- ✅ **Docker Ready**: Production-ready containerization

## Quick Start

```bash
# Build and start the server
docker build -t webhook-server .
docker run -d -p 8085:80 --name webhook-server webhook-server

# Access the dashboard
open http://localhost:8085/dashboard
```

## API Examples

### Create Multiple Endpoints
```bash
curl -X POST http://localhost:8085/qa/api/v3.0/endpoints/create \
  -H "Content-Type: application/json" \
  -d '{"count": 1000, "base_path": "test-endpoint"}'
```

### Configure Individual Endpoint
```bash
curl -X PUT http://localhost:8085/qa/api/v3.0/endpoints/test-endpoint-1/config \
  -H "Content-Type: application/json" \
  -d '{"response_code": 503, "randomness": {"enabled": true, "status_codes": [200, 500], "weights": [70, 30]}}'
```

### Test Endpoint
```bash
curl -X POST http://localhost:8085/qa/api/v3.0/dynamic/test-endpoint-1 \
  -H "Content-Type: application/json" \
  -d '{"test_data": "sample payload"}'
```

## Configuration

Key configuration options:

- **Response Codes**: Any HTTP status code
- **Response Timing**: Min/max latency simulation
- **Randomness**: Weighted random responses
- **Timeouts**: Configurable timeout simulation
- **Circuit Breakers**: Failure threshold simulation
- **Payload Responses**: Custom responses based on request content

## Architecture

- **Backend**: Flask with Gunicorn (1 worker, 4 threads)
- **Frontend**: Modern HTML5 with Tailwind CSS and Lucide icons
- **Storage**: In-memory with configurable limits
- **Health Checks**: Comprehensive endpoint monitoring

## Development

```bash
# Local development
pip install -r requirements.txt
python app.py

# Or use Docker Compose
docker-compose up --build
```

## Security Considerations

For production deployment, implement:

1. **Authentication**: API key or JWT-based authentication
2. **Rate Limiting**: Prevent abuse and DoS attacks  
3. **Input Validation**: Sanitize all user inputs
4. **Security Headers**: CSP, HSTS, X-Frame-Options
5. **Resource Limits**: Memory and endpoint creation limits

## License

Internal QA tool - Not for redistribution

## Support

For issues and feature requests, contact the QA Infrastructure team.