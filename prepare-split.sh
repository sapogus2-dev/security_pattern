#!/usr/bin/env sh
set -eu

project_dir=${1:-"$PWD"}

cp "$project_dir/services/controller/node_control.py" \
  "$project_dir/services/admission/node_control.py"
cp "$project_dir/services/controller/store.py" \
  "$project_dir/services/admission/store.py"
cp "$project_dir/services/controller/kube.py" \
  "$project_dir/services/job_manager/kube.py"
cp "$project_dir/services/controller/store.py" \
  "$project_dir/services/job_manager/store.py"

python3 -m py_compile \
  "$project_dir/services/gateway/main.py" \
  "$project_dir/services/admission/main.py" \
  "$project_dir/services/admission/node_control.py" \
  "$project_dir/services/admission/store.py" \
  "$project_dir/services/job_manager/main.py" \
  "$project_dir/services/job_manager/kube.py" \
  "$project_dir/services/job_manager/store.py"

echo "Split service sources prepared"
