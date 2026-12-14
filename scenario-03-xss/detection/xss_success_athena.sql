WITH decoded AS (
    SELECT
        from_iso8601_timestamp(time) AS ts,
        client_ip,
        elb_status_code,
        request_url,
        lower(coalesce(
            try(url_decode(url_decode(request_url))),
            try(url_decode(request_url)),
            request_url
        )) AS url
    FROM alb_logs
    WHERE from_iso8601_timestamp(time) > current_timestamp - INTERVAL '7' DAY
)

SELECT
    client_ip,
    count(*) AS confirmed_hits,
    count(DISTINCT request_url) AS unique_payloads,
    min(ts) AS first_seen,
    max(ts) AS last_seen,
    arbitrary(request_url) AS sample
FROM decoded
WHERE elb_status_code = 200
  AND regexp_like(url,
    '<\s*/?\s*(script|svg|img|iframe|body)|javascript:|[\s/"'']on[a-z]{3,}\s*=|document\.cookie|(alert|prompt|confirm)\s*[(`]')
GROUP BY client_ip
ORDER BY confirmed_hits DESC;
