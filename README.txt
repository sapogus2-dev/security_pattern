The package adds a preview control path on NodePort 30081.
It does not modify or stop the current job-controller on NodePort 30080.

Copy this package into the root of ~/security-pattern, then run:

  chmod 700 prepare-split.sh
  ./prepare-split.sh ~/security-pattern

Create ConfigMaps from the prepared sources and apply deploy/split-control-plane.yaml.
The chat instructions contain the token and validation commands.
