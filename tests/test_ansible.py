
import tempfile
import unittest
from pathlib import Path

from devinspect.engines.ansible import inspect_ansible_project


class TestAnsibleInspection(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.project_path = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def create_file(self, filename, content):
        file_path = self.project_path / filename
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")
        return file_path

    def test_detect_playbook(self):
        self.create_file(
            "playbook.yml",
            """
- hosts: all
  tasks:
    - name: Install nginx
      apt:
        name: nginx
""",
        )

        result = inspect_ansible_project(self.project_path)

        self.assertEqual(result["playbooks_detected"], 1)
        self.assertEqual(result["files_detected"], 1)

    def test_detect_inventory_file(self):
        self.create_file(
            "inventory.ini",
            """
[webservers]
server1 ansible_host=192.168.1.10
""",
        )

        result = inspect_ansible_project(self.project_path)

        self.assertEqual(result["inventory_files_detected"], 1)

    def test_detect_ansible_config(self):
        self.create_file(
            "ansible.cfg",
            """
[defaults]
inventory = inventory.ini
""",
        )

        result = inspect_ansible_project(self.project_path)

        self.assertEqual(result["config_files_detected"], 1)

    def test_detect_role_task_file(self):
        self.create_file(
            "roles/webserver/tasks/main.yml",
            """
- name: Install nginx
  apt:
    name: nginx
""",
        )

        result = inspect_ansible_project(self.project_path)

        self.assertEqual(result["task_files_detected"], 1)
        self.assertEqual(result["role_directories_detected"], 1)

    def test_detect_handlers(self):
        self.create_file(
            "roles/webserver/handlers/main.yml",
            """
- name: Restart nginx
  service:
    name: nginx
    state: restarted
""",
        )

        result = inspect_ansible_project(self.project_path)

        self.assertEqual(result["role_files_detected"], 1)
        self.assertEqual(result["handlers_detected"], 0)

    def test_detect_hardcoded_password(self):
        self.create_file(
            "playbook.yml",
            """
- hosts: all
  vars:
    ansible_password: "my-real-password"
""",
        )

        result = inspect_ansible_project(self.project_path)

        self.assertEqual(result["findings_count"], 1)
        self.assertEqual(
            result["findings"][0]["rule"],
            "hardcoded_credential",
        )
        self.assertEqual(
            result["findings"][0]["severity"],
            "critical",
        )

    def test_detect_disabled_host_key_checking(self):
        self.create_file(
            "ansible.cfg",
            """
[defaults]
host_key_checking = False
""",
        )

        result = inspect_ansible_project(self.project_path)

        self.assertEqual(result["findings_count"], 1)
        self.assertEqual(
            result["findings"][0]["rule"],
            "host_key_checking_disabled",
        )
        self.assertEqual(result["summary"]["high"], 1)

    def test_detect_privilege_escalation(self):
        self.create_file(
            "playbook.yml",
            """
- hosts: all
  become: true
  tasks: []
""",
        )

        result = inspect_ansible_project(self.project_path)

        self.assertEqual(result["findings_count"], 1)
        self.assertEqual(
            result["findings"][0]["rule"],
            "privilege_escalation",
        )
        self.assertEqual(result["summary"]["medium"], 1)

    def test_detect_shell_command(self):
        self.create_file(
            "playbook.yml",
            """
- hosts: all
  tasks:
    - name: Run a command
      shell: echo hello
""",
        )

        result = inspect_ansible_project(self.project_path)

        self.assertEqual(result["findings_count"], 1)
        self.assertEqual(
            result["findings"][0]["rule"],
            "shell_command_usage",
        )

    def test_ignore_commented_credentials(self):
        self.create_file(
            "playbook.yml",
            """
- hosts: all
  vars:
    # password: "not-a-real-password"
    environment: development
""",
        )

        result = inspect_ansible_project(self.project_path)

        self.assertEqual(result["findings_count"], 0)

    def test_ignore_placeholder_password(self):
        self.create_file(
            "playbook.yml",
            """
- hosts: all
  vars:
    password: "{{ vault_password }}"
""",
        )

        result = inspect_ansible_project(self.project_path)

        self.assertEqual(result["findings_count"], 0)

    def test_ignore_node_modules(self):
        self.create_file(
            "node_modules/package/playbook.yml",
            """
- hosts: all
  become: true
""",
        )

        result = inspect_ansible_project(self.project_path)

        self.assertEqual(result["files_detected"], 0)
        self.assertEqual(result["findings_count"], 0)

    def test_empty_project(self):
        result = inspect_ansible_project(self.project_path)

        self.assertEqual(result["files_detected"], 0)
        self.assertEqual(result["findings_count"], 0)

    def test_invalid_project_path(self):
        invalid_path = self.project_path / "does-not-exist"

        result = inspect_ansible_project(invalid_path)

        self.assertEqual(result["files_detected"], 0)
        self.assertEqual(result["findings_count"], 0)


if __name__ == "__main__":
    unittest.main()
