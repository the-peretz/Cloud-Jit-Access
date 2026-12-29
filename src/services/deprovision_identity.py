"""Actor attribution for revokes performed by the de-provisioning machinery.

Lives apart from ``scim_deprovision`` so ``lane_deprovision`` can use it without importing the module that imports it.
"""

#: Fixed actor for every revoke this worker performs. Not the SCIM token's
#: ``scim-<token_id>``: the token identified who *told* us, and that is already
#: on the inbound ``scim.*`` audit row; this row records who *acted*.
DEPROVISION_ACTOR = "scim-deprovision"

#: ``core.grants.revoke`` validates this against ``core.sources.SOURCES``, which
#: RAISES on an unknown value. ``"scim"`` was added there in Task 4.
DEPROVISION_SOURCE = "scim"

#: See the ``scim_deprovision`` module docstring: our machinery acted, downstream of the IdP event.
DEPROVISION_ACTOR_TYPE = "system"
