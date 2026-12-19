-- Part 2, Task 3: Early-warning detection rule (Athena SQL / CloudTrail Lake compatible)
-- Works directly against standard CloudTrail JSONL schema provided in part2-incident/cloudtrail.jsonl.
--
-- Catches ANY of four high-signal abuse indicators on IAM user access keys:
--   1. Backdoor persistence: iam:CreateAccessKey / UpdateAccessKey succeeding on any service user
--   2. Unexpected source IP: svc-report-export calling AWS from outside its known NAT IP (192.0.2.200)
--   3. Out-of-window activity: svc-report-export running outside its 02:00-02:15 UTC nightly job window
--   4. Unauthorized data access or recon: s3:GetObject on export buckets or denied IAM/EC2 probes
--
-- Schedule: run every 5 minutes (or convert eventName/sourceIPAddress predicates to EventBridge -> SNS/PagerDuty
-- for <60 second alerting).

SELECT
  eventTime,
  awsRegion,
  userIdentity.userName                  AS iam_user,
  userIdentity.accessKeyId               AS access_key_id,
  sourceIPAddress                        AS source_ip,
  userAgent                              AS user_agent,
  eventSource                            AS event_source,
  eventName                              AS event_name,
  errorCode                              AS error_code,
  requestParameters.bucketName           AS bucket_name,
  requestParameters.key                  AS object_key,
  responseElements.accessKey.accessKeyId AS newly_created_key_id,
  CASE
    WHEN eventName = 'CreateAccessKey' AND errorCode IS NULL
      THEN 'CRITICAL: New IAM access key created (persistence risk)'
    WHEN userIdentity.userName = 'svc-report-export'
         AND sourceIPAddress <> '192.0.2.200'
      THEN 'HIGH: Service account used from unexpected IP'
    WHEN userIdentity.userName = 'svc-report-export'
         AND eventName = 'GetObject'
         AND requestParameters.bucketName = 'learnapp-user-exports'
      THEN 'HIGH: Unexpected PII export download by write-only service user'
    WHEN userIdentity.userName = 'svc-report-export'
         AND substr(eventTime, 12, 5) NOT BETWEEN '02:00' AND '02:15'
      THEN 'HIGH: Service account called outside 02:00-02:15 UTC nightly window'
    WHEN errorCode IN ('AccessDenied', 'Client.UnauthorizedOperation')
      THEN 'MEDIUM: Denied IAM/EC2 recon or privilege escalation attempt'
    ELSE 'LOW: Review'
  END AS alert_severity
FROM cloudtrail_logs
WHERE
  userIdentity.type = 'IAMUser'
  AND (
    -- Persistence: creating a new access key for any IAM user (alert even without IP mismatch)
    eventName IN ('CreateAccessKey', 'UpdateAccessKey')
    -- Service user used outside expected NAT egress IP (eu-west-1 report-exporter)
    OR (
      userIdentity.userName = 'svc-report-export'
      AND sourceIPAddress <> '192.0.2.200'
    )
    -- Service user called outside expected 02:00-02:15 UTC nightly batch window
    OR (
      userIdentity.userName = 'svc-report-export'
      AND substr(eventTime, 12, 5) NOT BETWEEN '02:00' AND '02:15'
    )
    -- Write-only exporter reading PII exports (even if attacker somehow originated from the VM IP)
    OR (
      userIdentity.userName = 'svc-report-export'
      AND eventName = 'GetObject'
      AND requestParameters.bucketName IN ('learnapp-user-exports', 'learnapp-reports-prod')
    )
    -- Repeated denied recon/priv-esc actions from an IAMUser key
    OR errorCode IN ('AccessDenied', 'Client.UnauthorizedOperation')
  )
ORDER BY eventTime ASC;
