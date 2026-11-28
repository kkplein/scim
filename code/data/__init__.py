# data/__init__.py

import os

from data.plugins import Plugin

# Backend option: FreeIPA
freeipa_url = os.environ.get("FREEIPA_URL", None)

# Backend option: LDAP
DEFAULT_LDAP_BASENAME = "dc=example,dc=org"

ldap_hostname = os.environ.get("LDAP_HOSTNAME", None)
ldap_basename = os.environ.get(
    "LDAP_BASENAME", DEFAULT_LDAP_BASENAME
)
ldap_username = os.environ.get(
    "LDAP_USERNAME", f"cn=admin,{DEFAULT_LDAP_BASENAME}"
)
ldap_password = os.environ.get("LDAP_PASSWORD", None)

# Backend option: Mongo DB
mongo_db = os.environ.get("MONGO_DB", None)

# Backend option: SQL Databases
database_url = os.environ.get("DATABASE_URL", None)

# Backend option: File
data_path = os.environ.get("DATA_PATH", "/tmp")

# Backend option: Jumpcloud
jumpcloud_url = os.environ.get("JUMPCLOUD_URL", None)
jumpcloud_key = os.environ.get("JUMPCLOUD_KEY", None)

# Backend option: SCIM Forward
scim_forward_url = os.environ.get("SCIM_FORWARD_URL", None)
scim_forward_key = os.environ.get(
    "SCIM_FORWARD_KEY",
    os.environ.get("API_KEY", "secret")
)

# Backend option: Evolveum MidPoint
midpoint_url = os.environ.get("MIDPOINT_URL", None)

# Backend option: iRODS
irods_host = os.environ.get("IRODS_HOST", None)
irods_port = int(os.environ.get("IRODS_PORT", "1247"))
irods_zone = os.environ.get("IRODS_ZONE", None)
irods_admin_username = os.environ.get("IRODS_ADMIN_USERNAME", None)
irods_admin_password = os.environ.get("IRODS_ADMIN_PASSWORD", None)

user_model = Plugin().USERS
group_model = Plugin().GROUPS


if freeipa_url:
    from data.plugins.freeipa import (
        FreeIPAClient, FreeIPADirectory, FreeIPAUserPlugin,
        FreeIPAGroupPlugin, IDAllocator, start_reconciler
    )

    freeipa_password = os.environ.get("FREEIPA_PASSWORD", None)
    if not freeipa_password:
        raise Exception("FREEIPA_PASSWORD is required for the FreeIPA plugin")

    freeipa_username = os.environ.get("FREEIPA_USERNAME", "scim")
    freeipa_ca_cert = os.environ.get("FREEIPA_CA_CERT", None)

    # Seconds per FreeIPA request
    freeipa_timeout = int(os.environ.get("FREEIPA_TIMEOUT", "60"))

    freeipa_client = FreeIPAClient(
        freeipa_url, freeipa_username, freeipa_password, freeipa_ca_cert,
        freeipa_timeout
    )
    # The SCIM data is kept in FreeIPA, found with LDAP searches
    freeipa_directory = FreeIPADirectory(
        freeipa_url, freeipa_username, freeipa_password, freeipa_ca_cert,
        os.environ.get("FREEIPA_LDAP_URL", None), freeipa_timeout
    )

    # Optional: UIDs and GIDs from a dedicated range, instead of FreeIPA's own
    freeipa_ids = None
    freeipa_id_min = os.environ.get("FREEIPA_ID_MIN", None)
    freeipa_id_max = os.environ.get("FREEIPA_ID_MAX", None)
    if freeipa_id_min or freeipa_id_max:
        if not (freeipa_id_min and freeipa_id_max):
            raise Exception("Set both FREEIPA_ID_MIN and FREEIPA_ID_MAX")

        freeipa_ids = IDAllocator(
            freeipa_client,
            int(freeipa_id_min),
            int(freeipa_id_max),
            os.environ.get("FREEIPA_ID_COUNTER", "scim-id-counter")
        )

    Users = FreeIPAUserPlugin(
        user_model,
        freeipa_client,
        freeipa_directory,
        os.environ.get("FREEIPA_USER_CLASS", "scim"),
        freeipa_ids
    )
    Groups = FreeIPAGroupPlugin(
        group_model,
        freeipa_client,
        freeipa_directory,
        Users,
        os.environ.get("FREEIPA_GROUP_PREFIX", "sram-"),
        freeipa_ids
    )
    # Starts a background thread, see start_reconciler
    start_reconciler(
        Users, Groups, int(os.environ.get("FREEIPA_RECONCILE_INTERVAL", "300"))
    )

elif ldap_hostname:
    from data.plugins.ldap import LDAP_Plugin

    def user_dn(cls):
        return f"ou={user_model},{ldap_basename}"

    def group_dn(cls):
        return f"ou={group_model},{ldap_basename}"

    LDAP_Plugin.user_dn = classmethod(user_dn)
    LDAP_Plugin.group_dn = classmethod(group_dn)

    Users = LDAP_Plugin(
        user_model, ldap_hostname, ldap_username, ldap_password
    )
    Groups = LDAP_Plugin(
        group_model, ldap_hostname, ldap_username, ldap_password
    )

elif mongo_db:
    from data.plugins.mongo import MongoPlugin

    Users = MongoPlugin(user_model, mongo_db)
    Groups = MongoPlugin(group_model, mongo_db)
elif database_url:
    from data.plugins.sql import SQLPlugin

    Users = SQLPlugin(user_model, database_url)
    Groups = SQLPlugin(group_model, database_url)
elif jumpcloud_url:
    from data.plugins.jumpcloud import JumpCloudPlugin

    Users = JumpCloudPlugin(
        user_model,
        jumpcloud_url,
        jumpcloud_key
    )
    Groups = JumpCloudPlugin(
        group_model,
        jumpcloud_url,
        jumpcloud_key
    )
elif scim_forward_url:
    from data.plugins.scim import SCIM_Forward_Plugin

    Users = SCIM_Forward_Plugin(
        user_model,
        scim_forward_url,
        scim_forward_key
    )
    Groups = SCIM_Forward_Plugin(
        group_model,
        scim_forward_url,
        scim_forward_key
    )
elif midpoint_url:
    from data.plugins.midpoint import MidPointPlugin

    Users = MidPointPlugin(user_model)
    Groups = MidPointPlugin(group_model)
elif irods_host:
    from data.plugins.irods import iRODSPlugin

    Users = iRODSPlugin(
        user_model,
        irods_host,
        irods_port,
        irods_admin_username,
        irods_admin_password,
        irods_zone
    )
    Groups = iRODSPlugin(
        group_model,
        irods_host,
        irods_port,
        irods_admin_username,
        irods_admin_password,
        irods_zone
    )
else:
    from data.plugins.file import FilePlugin

    Users = FilePlugin(user_model, data_path)
    Groups = FilePlugin(group_model, data_path)
