package io.github.vvb2060.keyattestation.home

import android.content.Context
import io.github.vvb2060.keyattestation.R
import io.github.vvb2060.keyattestation.attestation.ProvisioningInfo
import rikka.html.text.HtmlCompat
import rikka.html.text.toHtml

abstract class Data {
    abstract val title: Int
    abstract val description: Int
    open fun getMessage(context: Context): CharSequence =
        context.getString(description).toHtml(HtmlCompat.FROM_HTML_OPTION_TRIM_WHITESPACE)
}

open class CommonData(
    override val title: Int,
    override val description: Int,
    val data: String? = null
) : Data()

class ApprovalItemData(
    title: Int,
    description: Int,
    data: String?,
    val approvalStatus: String?
) : CommonData(title, description, data) {
    val isApproved: Boolean get() = approvalStatus == "APPROVED"

    fun getApprovalDescription(context: Context): String = context.getString(
        R.string.provisioning_info_approval_status,
        approvalStatus?.ifEmpty { context.getString(R.string.empty) }
            ?: context.getString(R.string.provisioning_info_approval_unavailable)
    )

    override fun getMessage(context: Context): CharSequence {
        val empty = context.getString(R.string.empty)
        val value = data?.ifEmpty { empty } ?: empty
        val status = approvalStatus?.ifEmpty { empty }
            ?: context.getString(R.string.provisioning_info_approval_unavailable)
        return "$value \u00b7 $status"
    }
}

internal fun ProvisioningInfo.displayItems(showUnknownFields: Boolean): List<CommonData> = buildList {
    fun field(title: Int, description: Int, value: String?) {
        if (value != null) add(CommonData(title, description, value))
    }

    field(R.string.provisioning_info_certs_issued, R.string.provisioning_info_description, certsIssued?.toString())
    field(R.string.provisioning_info_manufacturer, R.string.provisioning_info_description, manufacturer)
    field(R.string.provisioning_info_attested_entity, R.string.provisioning_info_attested_entity_description, validatedAttestedEntity)
    if (vbMetaDigest != null || vbMetaApproval != null) {
        add(ApprovalItemData(R.string.provisioning_info_vbmeta_digest,
            R.string.provisioning_info_vbmeta_digest_description, vbMetaDigest, vbMetaApproval))
    }
    if (buildFingerprint != null || buildFingerprintApproval != null) {
        add(ApprovalItemData(R.string.provisioning_info_build_fingerprint,
            R.string.provisioning_info_build_fingerprint_description, buildFingerprint, buildFingerprintApproval))
    }
    field(R.string.provisioning_info_form_factor, R.string.provisioning_info_form_factor_description, deviceFormFactor)
    field(R.string.provisioning_info_lost_device, R.string.provisioning_info_lost_device_description, lostDevice?.toString())
    field(R.string.provisioning_info_patch_level, R.string.provisioning_info_patch_level_description, systemPatchLevel)
    field(R.string.provisioning_info_boot_state, R.string.provisioning_info_boot_state_description, verifiedBootState)
    if (showUnknownFields) {
        field(R.string.provisioning_info_unknown_fields, R.string.provisioning_info_unknown_fields_description,
            unknownFieldDetails.takeIf { it.isNotEmpty() })
    }
}

class StringData(
    override val title: Int,
    val data: String,
) : Data() {
    override val description = 0
    override fun getMessage(context: Context) = data
}

class HeaderData(
    override val title: Int,
    override val description: Int,
    val icon: Int,
    val color: Int
) : Data()

class AuthorizationItemData(
    override val title: Int,
    override val description: Int,
    val data: String,
    val tee: Boolean
) : Data() {
    constructor(title: Int, description: Int, data: String?, fallback: String?) :
            this(title, description, data ?: fallback!!, data != null)

    override fun getMessage(context: Context): CharSequence {
        val id = if (tee) R.string.tee_enforced_description else R.string.sw_enforced_description
        return "${context.getString(description)}<p>* ${context.getString(id)}"
            .toHtml(HtmlCompat.FROM_HTML_OPTION_TRIM_WHITESPACE)
    }
}

class SecurityLevelData(
    override val title: Int,
    override val description: Int,
    val securityLevelDescription: Int,
    val version: String,
    val securityLevel: Int
) : Data() {
    override fun getMessage(context: Context): CharSequence {
        val flags = HtmlCompat.FROM_HTML_SEPARATOR_LINE_BREAK_LIST_ITEM or
                HtmlCompat.FROM_HTML_OPTION_TRIM_WHITESPACE
        return ("${context.getString(description)}<p>" +
                context.getString(securityLevelDescription)).toHtml(flags)
    }
}
