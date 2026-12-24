# Bulk User Import/Export Documentation

## Overview

The Bulk Import/Export system provides comprehensive functionality for importing and exporting users in your Laravel 12 authentication service. It supports multiple file formats (CSV, JSON, Excel), validation, error reporting, and background processing.

## Features

- **Multi-format Support**: CSV, JSON, and Excel (XLSX)
- **Validation**: Comprehensive validation before import
- **Background Processing**: Queue-based async processing
- **Error Reporting**: Detailed error reports with row-level details
- **Progress Tracking**: Real-time progress updates
- **Organization Isolation**: Multi-tenant security
- **Retry Failed Jobs**: Automatic retry capability
- **Export Filtering**: Advanced filtering options

## API Endpoints

### Import Users

**POST** `/api/v1/bulk/users/import`

Upload a file to import users.

**Request:**
```bash
curl -X POST http://authos.test/api/v1/bulk/users/import \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -F "file=@users.csv" \
  -F "format=csv" \
  -F "update_existing=false" \
  -F "skip_invalid=true" \
  -F "default_role=User"
```

**Parameters:**
- `file` (required): File to import (max 10MB)
- `format` (optional): File format (csv, json, xlsx, xls; default: the extension of the file)
- `update_existing` (optional): Update the name of existing users of your organization; password and roles stay (default: false)
- `skip_invalid` (optional): Skip invalid records (default: true)
- `default_role` (optional): Role for new users whose row names none
- `batch_size` (optional): Batch processing size (default: 100)

**Response:**
```json
{
  "success": true,
  "message": "Import job started successfully",
  "data": {
    "job_id": 1,
    "status": "pending",
    "type": "import"
  }
}
```

### Export Users

**POST** `/api/v1/bulk/users/export`

Export users to a file.

**Request:**
```bash
curl -X POST http://authos.test/api/v1/bulk/users/export \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "format": "csv",
    "fields": ["id", "email", "name", "created_at"],
    "date_from": "2024-01-01",
    "date_to": "2024-12-31",
    "active_only": true
  }'
```

**Parameters:**
- `format` (required): Export format (csv, json, xlsx)
- `organization_id` (super admins only, default: your own organization): Organization to export. Everyone else exports their own organization.
- `fields` (optional): Fields to include in export
- `roles` (optional): Filter by roles
- `date_from` (optional): Filter by creation date
- `date_to` (optional): Filter by creation date
- `email_verified_only` (optional): Only verified users
- `active_only` (optional): Only active users
- `limit` (optional): Limit number of records (max 10,000)

**Response:**
```json
{
  "success": true,
  "message": "Export job started successfully",
  "data": {
    "job_id": 2,
    "status": "pending",
    "type": "export"
  }
}
```

### List Import/Export Jobs

**GET** `/api/v1/bulk/imports?type=import&status=completed`

List all import/export jobs for your organization.

**Query Parameters:**
- `type` (optional): Filter by type (import, export)
- `status` (optional): Filter by status (pending, processing, completed, failed, cancelled)
- `per_page` (optional): Results per page (default: 15)

**Response:**
```json
{
  "success": true,
  "data": [
    {
      "id": 1,
      "type": "import",
      "status": "completed",
      "total_records": 100,
      "valid_records": 95,
      "invalid_records": 5,
      "processed_records": 95,
      "failed_records": 0,
      "created_at": "2024-01-15T10:30:00Z"
    }
  ],
  "pagination": {
    "current_page": 1,
    "per_page": 15,
    "total": 1,
    "last_page": 1
  }
}
```

### Get Job Status

**GET** `/api/v1/bulk/imports/{job_id}`

Get detailed status of a specific job.

**Response:**
```json
{
  "success": true,
  "data": {
    "id": 1,
    "type": "import",
    "status": "completed",
    "status_label": "Completed",
    "total_records": 100,
    "valid_records": 95,
    "invalid_records": 5,
    "processed_records": 95,
    "failed_records": 0,
    "progress_percentage": 100,
    "file_format": "csv",
    "file_size": "10.5 KB",
    "validation_report": {
      "total_records": 100,
      "valid_records": 95,
      "invalid_records": 5,
      "summary": {
        "duplicate_emails": 2,
        "invalid_emails": 2,
        "missing_required_fields": 1,
        "invalid_roles": 0
      }
    },
    "has_errors": true,
    "error_count": 5,
    "started_at": "2024-01-15T10:30:00Z",
    "completed_at": "2024-01-15T10:35:00Z",
    "processing_time": 300
  }
}
```

The answer carries no file links. Fetch the files with the two downloads below.

### Download Error Report

**GET** `/api/v1/bulk/imports/{job_id}/errors`

Download CSV file with error details.

### Download Export File

**GET** `/api/v1/bulk/exports/{job_id}/download`

Download the exported file.

### Cancel Job

**POST** `/api/v1/bulk/imports/{job_id}/cancel`

Cancel a pending or processing job. A running import stops after the current batch; users created before that stay.

### Retry Failed Job

**POST** `/api/v1/bulk/imports/{job_id}/retry`

Retry a failed import job. Answers 400 when the job has not failed, and 409 when the user who started the import may no longer create users in that organization or its file is gone: upload the file again.

### How Long Files Are Kept

- Uploaded file: until the import completes or is cancelled. A failed import keeps it for a retry.
- Exports, error reports and the uploads of failed imports: 30 days, then `bulk-jobs:purge-files` deletes them (daily at 04:00). The job itself stays in the list, with the row numbers and reasons of rejected rows but without their data.
- Files of `POST /organizations/{id}/bulk/export-users`: one day, then `exports:purge-orphans` deletes them (daily at 04:20, on every server, because it also cleans the server's own disk).

### Delete Job

**DELETE** `/api/v1/bulk/imports/{job_id}`

Delete a completed or failed job.

## Import File Formats

### CSV Format

```csv
email,name
john.doe@example.com,John Doe
jane.smith@example.com,Jane Smith
```

**Required Fields:**
- `email`: Valid email address (unique)
- `name`: User's full name (max 255 characters)

**Other columns:**
- `role`: Role of the new user; an empty one means `default_role`, if one is sent. The row is refused when the role does not exist or when the person who starts the import may not grant it. Existing users keep their roles, also with `update_existing`.
- `password`, `organization_id`, `metadata`: Ignored. Users always join the organization of the person who starts the import.

Imported users get a random password that nobody sees. They set their own through "Forgot password" (`POST /api/v1/auth/password/email`). To import passwords, use `POST /api/v1/organizations/{id}/bulk/import-users`, which checks them against the password policy of the organization.

### JSON Format

```json
{
  "users": [
    {
      "email": "john.doe@example.com",
      "name": "John Doe"
    },
    {
      "email": "jane.smith@example.com",
      "name": "Jane Smith"
    }
  ]
}
```

A list of the same objects without `users` around it works too. `POST /api/v1/organizations/{id}/bulk/import-users` reads both forms as well.

### Excel Format

Excel files (.xlsx) follow the same structure as CSV files, with headers in the first row.

## Export File Formats

### Available Fields

- `id`: User ID
- `email`: Email address
- `name`: Full name
- `email_verified_at`: Email verification timestamp
- `created_at`: Account creation timestamp
- `updated_at`: Last update timestamp
- `organization_name`: Organization name
- `organization_id`: Organization ID
- `roles`: Comma-separated role names
- `is_active`: Active status (Yes/No)
- `mfa_enabled`: MFA status (Yes/No)
- `provider`: Login provider (Google, GitHub, etc.)

## Validation Rules

### Email Validation
- Must be valid email format, with a domain that has DNS records (each domain is looked up once per file)
- Must be unique (unless `update_existing` is true)
- Required field

### Name Validation
- Required field
- Maximum 255 characters

### Role Validation
- Must exist in the system
- Must be accessible to the organization
- The person who starts the import must be allowed to grant it

## Error Handling

### Error Report Format

When errors occur, you can download a CSV error report with:

```csv
row,email,name,errors
5,invalid-email,John Doe,"Invalid email format"
7,test@example.com,Jane Smith,"Email already exists in the system"
12,user@test.com,,"Field 'name' is required"
```

When the file has a `password` column, a row with an invalid email is reported without its email and name: the cells may have shifted, and the password may be in one of them.

### Common Errors

- **Invalid email format**: Email doesn't match RFC standards
- **Email already exists**: Duplicate email (when not updating)
- **Missing required fields**: Required fields are empty
- **Invalid role**: Role doesn't exist in system, or you may not grant it
- **Not UTF-8 text**: Excel saves a plain CSV in another encoding; choose "CSV UTF-8". Only `email`, `name` and `role` have to be UTF-8; other columns are ignored
- **More columns than the header**: Usually a comma in a value without quotes

## Performance Considerations

### Batch Processing

- Default batch size: 100 records
- Recommended range: 10-500 records per batch
- Larger batches = faster processing but more memory usage

### File Size Limits

- Maximum file size: 10MB

### Processing Time

An import job is stopped after 10 minutes and tried again, three attempts in total. A new attempt, also one you start with a retry, goes through the file again and counts the users that the same job created before as successful.

## Security Features

### Organization Isolation

- Users can only import/export within their organization
- Super admins have cross-organization access
- All operations are audit-logged

### File Validation

- MIME type validation
- File extension validation
- File size limits enforced
- Virus scanning (if configured)

### Data Protection

- Imported users get a random password, stored as a hash
- Sensitive data is not included in exports
- Files are stored securely with access controls

## Best Practices

### Before Import

1. **Prepare your data**
   - Use provided templates
   - Validate data externally
   - Remove duplicates

2. **Test with small batches**
   - Start with 10-50 records
   - Verify results
   - Scale up gradually

3. **Choose appropriate options**
   - `skip_invalid`: Recommended for large imports
   - `update_existing`: Use cautiously

### During Import

1. **Monitor progress**
   - Check job status regularly
   - Review validation reports
   - Download error reports if needed

2. **Handle errors**
   - Review error details
   - Fix source data
   - Retry if needed

### After Import

1. **Verify results**
   - Check user count
   - Verify role assignments
   - Ask the users to set their password

2. **Clean up**
   - Delete completed jobs after verification
   - Archive error reports
   - Update documentation

## Troubleshooting

### Import Failed

**Symptoms**: Job status shows "failed"

**Solutions**:
1. Download error report
2. Fix data issues
3. Use "Retry" button
4. Check file format

### Validation Errors

**Symptoms**: Many invalid records

**Solutions**:
1. Review error report
2. Check required fields
3. Validate email formats
4. Verify role names exist

### Timeout Errors

**Symptoms**: Job stuck in "processing"

**Solutions**:
1. Reduce batch size
2. Split large files
3. Check queue worker status
4. Contact administrator

### Permission Errors

**Symptoms**: "Unauthorized" responses

**Solutions**:
1. Verify user has `users.create` permission
2. Check organization context
3. Verify API token is valid

## Sample Files

Sample import templates are available in:
- `/storage/app/samples/users_import_template.csv`
- `/storage/app/samples/users_import_template.json`

## Queue Configuration

Ensure your queue worker is running:

```bash
herd php artisan queue:work --queue=default --tries=3 --timeout=600
```

## Monitoring

### Check Job Status

```bash
herd php artisan queue:monitor
```

### View Failed Jobs

```bash
herd php artisan queue:failed
```

### Retry Failed Jobs

```bash
herd php artisan queue:retry all
```

## Support

For issues or questions:
- Check error reports for detailed messages
- Review validation rules
- Contact support with job ID
