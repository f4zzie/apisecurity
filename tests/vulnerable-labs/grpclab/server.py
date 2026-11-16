"""grpclab: a minimal gRPC server with server reflection, for verifying the grpcurl adapter.

It exposes the standard health service and reflection only. Loopback only.
Needs grpcio, grpcio-health-checking and grpcio-reflection, which APIsec itself does not depend on:

    uv run --isolated --no-project --with grpcio --with grpcio-health-checking --with grpcio-reflection \
        python tests/vulnerable-labs/grpclab/server.py PORT
"""

import sys
from concurrent import futures

import grpc
from grpc_health.v1 import health, health_pb2, health_pb2_grpc
from grpc_reflection.v1alpha import reflection


def main() -> None:
    port = int(sys.argv[1])
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
    health_pb2_grpc.add_HealthServicer_to_server(health.HealthServicer(), server)
    names = (health_pb2.DESCRIPTOR.services_by_name["Health"].full_name, reflection.SERVICE_NAME)
    reflection.enable_server_reflection(names, server)
    server.add_insecure_port(f"127.0.0.1:{port}")
    server.start()
    print("ready", flush=True)
    server.wait_for_termination()


if __name__ == "__main__":
    main()
