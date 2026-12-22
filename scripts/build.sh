#!/bin/bash
go build -o boringproxy .
sudo setcap cap_net_bind_service=+ep boringproxy
