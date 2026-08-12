#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
venv_dir="${project_dir}/.venv"
module_source="${project_dir}/metasploit/modules/post/multi/gather/glassbox_trace.rb"
module_target="${HOME}/.msf4/modules/post/multi/gather/glassbox_trace.rb"

command -v python3 >/dev/null 2>&1 || { echo "Python 3 is required." >&2; exit 1; }
python3 -m venv "${venv_dir}"
"${venv_dir}/bin/python" -m pip install --upgrade pip
"${venv_dir}/bin/python" -m pip install --editable "${project_dir}"

mkdir -p "$(dirname "${module_target}")"
install -m 0600 "${module_source}" "${module_target}"

echo "GlassBox installed."
echo "Activate: source ${venv_dir}/bin/activate"
echo "Showcase: glassbox demo"
echo "Full show: glassbox show --speed 1.15"
echo "Metasploit: start msfconsole, run reload_all, then use post/multi/gather/glassbox_trace"
