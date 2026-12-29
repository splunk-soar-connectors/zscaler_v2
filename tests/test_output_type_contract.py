# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
from src.actions.add_group_user import AddGroupUserOutput
from src.actions.add_group_user import DepartmentOutput as AddGroupDepartmentOutput
from src.actions.add_group_user import GroupsOutput as AddGroupGroupsOutput
from src.actions.get_admin_users import (
    AdminscopescopeentitiesOutput,
    AdminscopescopegroupmemberentitiesOutput,
    GetAdminUsersOutput,
    RoleOutput,
)
from src.actions.remove_group_user import DepartmentOutput as RemoveGroupDepartmentOutput
from src.actions.remove_group_user import GroupsOutput as RemoveGroupGroupsOutput
from src.actions.remove_group_user import RemoveGroupUserOutput
from src.actions.update_user import DepartmentOutput as UpdateUserDepartmentOutput
from src.actions.update_user import GroupsOutput as UpdateUserGroupsOutput
from src.actions.update_user import UpdateUserOutput
from src.app import create_zscaler_soar_connector_app


def _outputs_by_action() -> dict[str, dict[str, dict[str, object]]]:
    app = create_zscaler_soar_connector_app()
    return {
        action.identifier: {output["data_path"]: output for output in action.model_dump()["output"]}
        for action in app.actions_manager.get_actions_meta_list()
    }


def test_collection_outputs_use_wildcard_datapaths() -> None:
    outputs = _outputs_by_action()

    expected_collection_paths = {
        "allow_web_destination": {
            "action_result.data.*.whitelistUrls.*",
            "action_result.summary.ignored.*",
            "action_result.summary.updated.*",
        },
        "block_web_destination": {
            "action_result.summary.ignored.*",
            "action_result.summary.updated.*",
        },
        "get_category_details": {
            "action_result.data.*.keywords.*",
            "action_result.data.*.urls.*",
        },
        "list_destination_groups": {
            "action_result.data.*.addresses.*",
            "action_result.data.*.countries.*",
            "action_result.data.*.ipCategories.*",
        },
        "lookup_web_destination": {
            "action_result.data.*.urlClassifications.*",
            "action_result.data.*.urlClassificationsWithSecurityAlert.*",
        },
    }

    for action, expected_paths in expected_collection_paths.items():
        assert expected_paths <= outputs[action].keys()


def test_echoed_parameters_keep_numeric_and_boolean_types() -> None:
    outputs = _outputs_by_action()

    assert outputs["get_departments"]["action_result.parameter.page"]["data_type"] == "numeric"
    assert outputs["get_departments"]["action_result.parameter.page_size"]["data_type"] == "numeric"
    assert (
        outputs["list_url_categories"]["action_result.parameter.get_ids_and_names_only"][
            "data_type"
        ]
        == "boolean"
    )


def test_web_destination_list_outputs_have_matching_cef_types() -> None:
    outputs = _outputs_by_action()
    expected_cef_types = {"url", "domain", "ip", "ipv6"}

    for action in ("get_allowlist", "get_denylist"):
        output = outputs[action]["action_result.data.*.url"]
        assert set(output["contains"]) == expected_cef_types


def test_user_and_group_output_identifiers_are_integers() -> None:
    expected_annotations = (
        (AddGroupDepartmentOutput, "id", int | None),
        (AddGroupGroupsOutput, "id", int | None),
        (AddGroupUserOutput, "id", int | None),
        (RemoveGroupDepartmentOutput, "id", int),
        (RemoveGroupGroupsOutput, "id", int),
        (RemoveGroupUserOutput, "id", int | None),
        (UpdateUserDepartmentOutput, "id", int),
        (UpdateUserGroupsOutput, "id", int),
        (UpdateUserOutput, "id", int | None),
        (AdminscopescopeentitiesOutput, "id", int),
        (AdminscopescopegroupmemberentitiesOutput, "id", int),
        (RoleOutput, "id", int),
        (GetAdminUsersOutput, "id", int),
    )

    for output_model, field_name, annotation in expected_annotations:
        assert output_model.model_fields[field_name].annotation == annotation
