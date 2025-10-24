# Devo SIEM - Subquery Examples

## Overview

Devo uses LINQ-based query language to analyze security logs and events. Subqueries allow you to use the result of one query as a filter in another query, enabling correlation of data from different log sources in a single search.

## Subquery Syntax

The basic syntax for a Devo subquery is:

```
from table1
where field1 in (
  from table2
  select field2
)
```

### Key Requirements

1. **Encapsulation**: The full subquery must be enclosed in brackets `()`
2. **Filtering Clause**: Must be preceded by `where <field(s)> in`
3. **Data Type Matching**: The data types of fields in the subquery and main query must match
4. **Field Names**: Column names can be different between subquery and main query
5. **Time Bounds**: Subqueries must be time-bound and defined in the past
6. **Non-contextual**: Subqueries must be syntactically and semantically correct on their own

## Example 1: Basic Subquery with userId

Combine authentication logs with user activity logs to find activities from users who failed login attempts:

```
from siem.logtrust.web.activity
where userId in (
  from siem.logtrust.web.auth
  where eventdate >= now() - 1 * hour()
  where result = "failed"
  select userId
)
select userId, activity, eventdate, srcIp
```

**Explanation**:
- Main query: Retrieves user activities from the activity table
- Subquery: Identifies users with failed login attempts in the last hour
- Common field: `userId` links both tables

## Example 2: Subquery with Multiple Conditions

Find web requests from users who accessed sensitive endpoints:

```
from firewall.web.requests
where userId in (
  from siem.logtrust.web.access
  where eventdate >= now() - 24 * hour()
  where path contains "/admin" or path contains "/api/sensitive"
  where statusCode = 200
  select userId
)
where eventdate >= now() - 24 * hour()
select userId, method, uri, srcIp, userAgent, eventdate
```

**Explanation**:
- Subquery: Finds users who successfully accessed sensitive paths
- Main query: Shows all firewall requests from those users
- Time range: Last 24 hours for both queries

## Example 3: Combining User and Authentication Data

Correlate user profile changes with recent authentication events:

```
from user.profile.changes
where userId in (
  from authentication.events
  where eventdate >= startdate("15 minutes ago")
  where authMethod = "password_reset" or authMethod = "mfa_disabled"
  select userId
)
select userId, changeType, oldValue, newValue, changedBy, eventdate
group by userId, changeType
```

**Explanation**:
- Subquery: Identifies users who reset passwords or disabled MFA
- Main query: Shows profile changes made by these users
- Use case: Detect potential account takeover scenarios

## Example 4: Advanced - Multiple Field Matching

When you need to match on multiple fields, you can use this pattern:

```
from network.connections
where clientIp, userId in (
  from security.alerts
  where eventdate >= now() - 2 * hour()
  where severity >= 7
  select srcIp, userId
)
select clientIp, userId, destIp, destPort, bytesOut, eventdate
```

**Explanation**:
- Matches on both `clientIp/srcIp` AND `userId`
- Useful for correlating network activity with security alerts
- Field order must match between main query and subquery

## Example 5: Subquery with Aggregation

Find users with abnormally high activity compared to users flagged in security events:

```
from application.access.logs
where userId in (
  from security.anomaly.detection
  where eventdate >= now() - 1 * day()
  where anomalyType = "unusual_access_pattern"
  where score > 80
  select userId
)
group by userId, action
select userId, action, count() as actionCount
having actionCount > 100
```

**Explanation**:
- Subquery: Identifies users with anomaly detections
- Main query: Counts their actions and filters for high activity
- Use case: Investigate potential insider threats or compromised accounts

## Example 6: Time-Bounded Subquery with Different Time Ranges

Query activities from users who logged in during off-hours:

```
from siem.logtrust.web.activity
where eventdate >= now() - 8 * hour()
where userId in (
  from authentication.login.events
  where eventdate >= now() - 24 * hour()
  where hour(eventdate) >= 22 or hour(eventdate) <= 6
  where loginStatus = "success"
  select userId
)
select userId, activity, eventdate, srcIp
```

**Explanation**:
- Subquery: Finds users who logged in during off-hours (10 PM - 6 AM) in last 24h
- Main query: Shows activities from those users in the last 8 hours
- Different time ranges for main query vs subquery

## Example 7: Threat Hunting - Lateral Movement Detection

Detect potential lateral movement by finding systems accessed by users with compromised credentials:

```
from network.rdp.connections
where userId in (
  from threat.indicators.compromised
  where eventdate >= now() - 7 * day()
  where indicatorType = "compromised_credentials"
  select userId
)
select userId, sourceHost, targetHost, eventdate, sessionDuration
group by userId, targetHost
```

**Explanation**:
- Subquery: Identifies users with compromised credentials
- Main query: Shows RDP connections from these users
- Use case: Track lateral movement in a network breach

## Best Practices

1. **Always specify time ranges**: Include `where eventdate >= ...` in both main and subquery
2. **Use appropriate time windows**: Match your investigation timeframe
3. **Test subqueries independently**: Verify the subquery returns expected results before combining
4. **Consider performance**: Limit the time range and use specific filters to reduce data volume
5. **Field type matching**: Ensure fields used in the `where ... in` clause have matching data types
6. **Use descriptive aliases**: Use meaningful names in select statements for clarity

## Common Use Cases for Security Analysis

### Account Takeover Detection
```
from user.actions
where userId in (
  from failed.authentication
  where attempts > 5
  select userId
)
```

### Data Exfiltration Investigation
```
from network.egress
where userId in (
  from file.access.logs
  where fileSensitivity = "confidential"
  select userId
)
```

### Privilege Escalation Tracking
```
from admin.actions
where userId in (
  from privilege.changes
  where newRole = "admin"
  select userId
)
```

## Troubleshooting

### Error: "Type mismatch in subquery"
- **Solution**: Ensure the field types match. If userId is a string in one table and integer in another, cast appropriately.

### Error: "Subquery must be time-bound"
- **Solution**: Add explicit time range using `where eventdate >= ...` in the subquery.

### Empty Results
- **Solution**: Test the subquery independently to verify it returns data. Check time ranges overlap correctly.

### Performance Issues
- **Solution**: Narrow time ranges, add more specific filters, use indexed fields where possible.

## References

- Official Documentation: https://docs.devo.com/confluence/ndt/searching-data/building-a-query/subqueries
- LINQ Query Syntax: https://docs.devo.com/confluence/ndt/searching-data/building-a-query/build-a-query-using-linq
- Devo LINQ Cheat Sheet: https://cheatography.com/elpluto/cheat-sheets/devo-linq-query-language-syntax/
