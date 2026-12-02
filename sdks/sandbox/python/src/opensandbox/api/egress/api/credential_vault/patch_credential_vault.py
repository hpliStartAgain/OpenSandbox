#
# Copyright 2026 The OpenSandbox Authors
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
#

from http import HTTPStatus
from typing import Any

import httpx

from ... import errors
from ...client import AuthenticatedClient, Client
from ...models.credential_vault_mutation_request import CredentialVaultMutationRequest
from ...models.credential_vault_state import CredentialVaultState
from ...types import Response


def _get_kwargs(
    *,
    body: CredentialVaultMutationRequest,
) -> dict[str, Any]:
    headers: dict[str, Any] = {}

    _kwargs: dict[str, Any] = {
        "method": "patch",
        "url": "/credential-vault",
    }

    _kwargs["json"] = body.to_dict()

    headers["Content-Type"] = "application/json"

    _kwargs["headers"] = headers
    return _kwargs


def _parse_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> CredentialVaultState | str | None:
    if response.status_code == 200:
        response_200 = CredentialVaultState.from_dict(response.json())

        return response_200

    if response.status_code == 400:
        response_400 = response.text
        return response_400

    if response.status_code == 401:
        response_401 = response.text
        return response_401

    if response.status_code == 404:
        response_404 = response.text
        return response_404

    if response.status_code == 409:
        response_409 = response.text
        return response_409

    if response.status_code == 412:
        response_412 = response.text
        return response_412

    if client.raise_on_unexpected_status:
        raise errors.UnexpectedStatus(response.status_code, response.content)
    else:
        return None


def _build_response(
    *, client: AuthenticatedClient | Client, response: httpx.Response
) -> Response[CredentialVaultState | str]:
    return Response(
        status_code=HTTPStatus(response.status_code),
        content=response.content,
        headers=response.headers,
        parsed=_parse_response(client=client, response=response),
    )


def sync_detailed(
    *,
    client: AuthenticatedClient | Client,
    body: CredentialVaultMutationRequest,
) -> Response[CredentialVaultState | str]:
    """Atomically mutate sandbox-local credentials and bindings

     In credential-bound mode, send the revision from the last Vault read as
    `expectedRevision`. Omission returns 400 and a stale revision returns 412.
    In all mode the guard is optional and a stale revision returns 409.
    After a lost response, read the Vault and compare its metadata with the
    intended state. A recreated Vault can reuse a revision. If its identity
    or secret value is uncertain, consult your lifecycle records and credential
    source before constructing a new mutation.

    Args:
        body (CredentialVaultMutationRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[CredentialVaultState | str]
    """

    kwargs = _get_kwargs(
        body=body,
    )

    response = client.get_httpx_client().request(
        **kwargs,
    )

    return _build_response(client=client, response=response)


def sync(
    *,
    client: AuthenticatedClient | Client,
    body: CredentialVaultMutationRequest,
) -> CredentialVaultState | str | None:
    """Atomically mutate sandbox-local credentials and bindings

     In credential-bound mode, send the revision from the last Vault read as
    `expectedRevision`. Omission returns 400 and a stale revision returns 412.
    In all mode the guard is optional and a stale revision returns 409.
    After a lost response, read the Vault and compare its metadata with the
    intended state. A recreated Vault can reuse a revision. If its identity
    or secret value is uncertain, consult your lifecycle records and credential
    source before constructing a new mutation.

    Args:
        body (CredentialVaultMutationRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        CredentialVaultState | str
    """

    return sync_detailed(
        client=client,
        body=body,
    ).parsed


async def asyncio_detailed(
    *,
    client: AuthenticatedClient | Client,
    body: CredentialVaultMutationRequest,
) -> Response[CredentialVaultState | str]:
    """Atomically mutate sandbox-local credentials and bindings

     In credential-bound mode, send the revision from the last Vault read as
    `expectedRevision`. Omission returns 400 and a stale revision returns 412.
    In all mode the guard is optional and a stale revision returns 409.
    After a lost response, read the Vault and compare its metadata with the
    intended state. A recreated Vault can reuse a revision. If its identity
    or secret value is uncertain, consult your lifecycle records and credential
    source before constructing a new mutation.

    Args:
        body (CredentialVaultMutationRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        Response[CredentialVaultState | str]
    """

    kwargs = _get_kwargs(
        body=body,
    )

    response = await client.get_async_httpx_client().request(**kwargs)

    return _build_response(client=client, response=response)


async def asyncio(
    *,
    client: AuthenticatedClient | Client,
    body: CredentialVaultMutationRequest,
) -> CredentialVaultState | str | None:
    """Atomically mutate sandbox-local credentials and bindings

     In credential-bound mode, send the revision from the last Vault read as
    `expectedRevision`. Omission returns 400 and a stale revision returns 412.
    In all mode the guard is optional and a stale revision returns 409.
    After a lost response, read the Vault and compare its metadata with the
    intended state. A recreated Vault can reuse a revision. If its identity
    or secret value is uncertain, consult your lifecycle records and credential
    source before constructing a new mutation.

    Args:
        body (CredentialVaultMutationRequest):

    Raises:
        errors.UnexpectedStatus: If the server returns an undocumented status code and Client.raise_on_unexpected_status is True.
        httpx.TimeoutException: If the request takes longer than Client.timeout.

    Returns:
        CredentialVaultState | str
    """

    return (
        await asyncio_detailed(
            client=client,
            body=body,
        )
    ).parsed
