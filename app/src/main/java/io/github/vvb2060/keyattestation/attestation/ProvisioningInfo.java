package io.github.vvb2060.keyattestation.attestation;

import android.util.Log;

import java.io.ByteArrayInputStream;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.text.ParsePosition;
import java.text.SimpleDateFormat;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.StringJoiner;
import java.util.TimeZone;

import co.nstant.in.cbor.CborDecoder;
import co.nstant.in.cbor.CborException;
import co.nstant.in.cbor.model.DataItem;
import co.nstant.in.cbor.model.Map;
import co.nstant.in.cbor.model.Number;
import co.nstant.in.cbor.model.SimpleValue;
import co.nstant.in.cbor.model.UnicodeString;
import io.github.vvb2060.keyattestation.AppApplication;

public class ProvisioningInfo {
    private static final String OID = "1.3.6.1.4.1.11129.2.1.30";

    private Integer certsIssued;
    private String manufacturer;
    private String validatedAttestedEntity;
    private String vbMetaApproval;
    private String vbMetaDigest;
    private String buildFingerprintApproval;
    private String buildFingerprint;
    private String deviceFormFactor;
    private Boolean lostDevice;
    private String systemPatchLevel;
    private String verifiedBootState;
    private final java.util.Map<String, DataItem> unknownFields = new LinkedHashMap<>();

    private ProvisioningInfo(Map map) {
        readFields(map, "");
    }

    private void readFields(Map map, String prefix) {
        for (var key : map.getKeys()) {
            var value = map.get(key);
            String path;
            if (key instanceof Number number && !key.hasTag()) {
                path = prefix + number.getValue();
                if (!value.hasTag() && readKnownField(path, value)) continue;
            } else {
                path = prefix + "[" + CborUtils.diagnostic(key) + "]";
            }
            unknownFields.put(path, value);
        }
    }

    private boolean readKnownField(String path, DataItem value) {
        if (value instanceof UnicodeString string) {
            switch (path) {
                case "3" -> manufacturer = string.getString();
                case "4" -> validatedAttestedEntity = string.getString();
                case "5.1" -> vbMetaApproval = string.getString();
                case "5.2" -> vbMetaDigest = string.getString();
                case "5.3" -> buildFingerprintApproval = string.getString();
                case "5.4" -> buildFingerprint = string.getString();
                case "5.6" -> deviceFormFactor = string.getString();
                case "8" -> verifiedBootState = string.getString();
                default -> { return false; }
            }
        } else if (path.equals("5") && value instanceof Map buildInfo) {
            readFields(buildInfo, "5.");
        } else if (path.equals("6") && value instanceof SimpleValue simple) {
            switch (simple.getSimpleValueType()) {
                case TRUE -> lostDevice = true;
                case FALSE -> lostDevice = false;
                default -> { return false; }
            }
        } else if (path.equals("1") && value instanceof Number number && number.getValue().bitLength() <= 31) {
            certsIssued = number.getValue().intValue();
        } else if (path.equals("7") && value instanceof Number number) {
            String date = number.getValue().toString();
            if (date.length() != 8 || number.getValue().signum() <= 0) return false;
            var format = new SimpleDateFormat("yyyyMMdd", Locale.ROOT);
            format.setLenient(false);
            format.setTimeZone(TimeZone.getTimeZone("UTC"));
            if (format.parse(date, new ParsePosition(0)) == null) return false;
            systemPatchLevel = date.substring(0, 4) + "-" + date.substring(4, 6) + "-" + date.substring(6);
        } else {
            return false;
        }
        return true;
    }

    public static ProvisioningInfo get(X509Certificate cert) {
        var bytes = cert.getExtensionValue(OID);
        return bytes == null ? null : parseExtension(bytes);
    }

    static ProvisioningInfo parseExtension(byte[] bytes) {
        try {
            var asn1 = Asn1Utils.getAsn1EncodableFromBytes(bytes);
            var cborBytes = Asn1Utils.getByteArrayFromAsn1(asn1);
            var decoder = new CborDecoder(new ByteArrayInputStream(cborBytes)) {
                @Override
                public DataItem decodeNext() throws CborException {
                    var item = super.decodeNext();
                    // The decoder attaches tags in place, including to shared simple-value singletons.
                    if (item == SimpleValue.TRUE || item == SimpleValue.FALSE
                            || item == SimpleValue.NULL || item == SimpleValue.UNDEFINED) {
                        return new SimpleValue(((SimpleValue) item).getValue());
                    }
                    return item;
                }
            };
            decoder.setAutoDecodeRationalNumbers(false);
            decoder.setAutoDecodeLanguageTaggedStrings(false);
            var data = decoder.decode().get(0);
            if (!(data instanceof Map map)) {
                Log.w(AppApplication.TAG, "Invalid provisioning info type");
                return null;
            }
            return new ProvisioningInfo(map);
        } catch (CborException | CertificateParsingException | RuntimeException e) {
            Log.e(AppApplication.TAG, "Invalid provisioning info: " + e.getClass().getSimpleName());
            return null;
        }
    }

    public Integer getCertsIssued() {
        return certsIssued;
    }

    public String getManufacturer() {
        return manufacturer;
    }

    public String getValidatedAttestedEntity() {
        return validatedAttestedEntity;
    }

    public String getVbMetaApproval() {
        return vbMetaApproval;
    }

    public String getVbMetaDigest() {
        return vbMetaDigest;
    }

    public String getBuildFingerprintApproval() {
        return buildFingerprintApproval;
    }

    public String getBuildFingerprint() {
        return buildFingerprint;
    }

    public Boolean getLostDevice() {
        return lostDevice;
    }

    public String getDeviceFormFactor() {
        return deviceFormFactor;
    }

    public String getSystemPatchLevel() {
        return systemPatchLevel;
    }

    public String getVerifiedBootState() {
        return verifiedBootState;
    }

    public String getUnknownFieldDetails() {
        var lines = new StringJoiner("\n");
        unknownFields.forEach((path, value) -> lines.add(path + " = " + CborUtils.diagnostic(value)));
        return lines.toString();
    }
}
