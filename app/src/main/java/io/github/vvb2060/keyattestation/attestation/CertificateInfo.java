package io.github.vvb2060.keyattestation.attestation;

import android.util.Log;

import org.json.JSONObject;

import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Objects;

import io.github.vvb2060.keyattestation.AppApplication;

public class CertificateInfo {
    public static final int CERT_UNKNOWN = 0;
    public static final int CERT_SIGN = 1;
    public static final int CERT_REVOKED = 2;
    public static final int CERT_EXPIRED = 3;
    public static final int CERT_NORMAL = 4;

    private final X509Certificate cert;
    private RootPublicKey.Status issuer = RootPublicKey.Status.UNKNOWN;
    private int status = CERT_UNKNOWN;
    private GeneralSecurityException securityException;
    private RevocationList revocation;
    private Attestation attestation;
    private CertificateParsingException certException;

    private final ProvisioningInfo provisioningInfo;

    private CertificateInfo(X509Certificate cert) {
        this.cert = cert;
        provisioningInfo = ProvisioningInfo.get(cert);
    }

    public X509Certificate getCert() {
        return cert;
    }

    public RootPublicKey.Status getIssuer() {
        return issuer;
    }

    public int getStatus() {
        return status;
    }

    public GeneralSecurityException getSecurityException() {
        return securityException;
    }

    public Attestation getAttestation() {
        return attestation;
    }

    public CertificateParsingException getCertException() {
        return certException;
    }

    public ProvisioningInfo getProvisioningInfo() {
        return provisioningInfo;
    }

    private void checkIssuer() {
        var publicKey = cert.getPublicKey().getEncoded();
        issuer = RootPublicKey.check(publicKey);
    }

    private void checkStatus(PublicKey parentKey, JSONObject revocations) {
        status = CERT_SIGN;
        try {
            cert.verify(parentKey);
        } catch (GeneralSecurityException e) {
            Log.e(AppApplication.TAG, "checkStatus", e);
            securityException = e;
            return;
        }
        checkValidity(RevocationList.get(revocations, cert.getSerialNumber()));
    }

    private void checkValidity(RevocationList revocation) {
        this.revocation = revocation;
        securityException = null;
        try {
            status = CERT_REVOKED;
            if (revocation != null) {
                throw new CertificateException("Certificate revocation " + revocation);
            }
            status = CERT_EXPIRED;
            cert.checkValidity();
            status = CERT_NORMAL;
        } catch (GeneralSecurityException e) {
            Log.e(AppApplication.TAG, "checkStatus", e);
            securityException = e;
        }
    }

    private boolean checkAttestation() {
        boolean terminate;
        try {
            attestation = Attestation.loadFromCertificate(cert);
            // If key purpose included KeyPurpose::SIGN,
            // then it could be used to sign arbitrary data, including any tbsCertificate,
            // and so an attestation produced by the key would have no security properties.
            // If the parent certificate can attest that the key purpose is only KeyPurpose::ATTEST_KEY,
            // then the child certificate can be trusted.
            var purposes = attestation.getTeeEnforced().getPurposes();
            terminate = purposes == null || !purposes.contains(AuthorizationList.KM_PURPOSE_ATTEST_KEY);
        } catch (CertificateParsingException e) {
            certException = e;
            terminate = false;
        }
        return terminate;
    }

    public static void parse(List<X509Certificate> certs, List<CertificateInfo> infoList) {
        var revocations = RevocationList.snapshot();
        var parent = certs.get(certs.size() - 1);
        for (int i = certs.size() - 1; i >= 0; i--) {
            var parentKey = parent.getPublicKey();
            var info = new CertificateInfo(certs.get(i));
            infoList.add(info);
            info.checkStatus(parentKey, revocations);
            if (parent == info.cert) {
                info.checkIssuer();
            } else {
                parent = info.cert;
            }
            if (info.checkAttestation()) {
                break;
            }
        }
    }

    public static boolean refreshRevocations(List<CertificateInfo> certs) {
        if (certs.isEmpty()) return false;
        var revocations = RevocationList.snapshot();
        boolean changed = false;
        for (var info : certs) {
            if (info.status == CERT_SIGN) continue;
            var revocation = RevocationList.get(revocations, info.cert.getSerialNumber());
            if (!Objects.equals(info.revocation, revocation)) {
                info.checkValidity(revocation);
                changed = true;
            }
        }
        return changed;
    }
}
