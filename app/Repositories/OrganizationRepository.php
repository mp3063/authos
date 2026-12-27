<?php

namespace App\Repositories;

use App\Models\Organization;
use App\Repositories\Contracts\OrganizationRepositoryInterface;
use Illuminate\Contracts\Pagination\LengthAwarePaginator;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Collection;

/**
 * Organization repository implementation
 */
class OrganizationRepository extends BaseRepository implements OrganizationRepositoryInterface
{
    /**
     * OrganizationRepository constructor.
     */
    public function __construct(Organization $model)
    {
        parent::__construct($model);
    }

    /**
     * Find organization by slug
     */
    public function findBySlug(string $slug): ?Organization
    {
        return $this->model
            ->where('slug', $slug)
            ->first();
    }

    /**
     * Get organizations with application counts
     */
    public function getWithApplicationCounts(): Collection
    {
        return $this->model
            ->with('applications')
            ->get();
    }

    /**
     * Get active organizations
     */
    public function getActiveOrganizations(): Collection
    {
        return $this->model
            ->where('is_active', true)
            ->orderBy('name')
            ->get();
    }

    /**
     * Get organizations created in date range
     */
    public function getOrganizationsCreatedBetween(string $startDate, string $endDate): Collection
    {
        return $this->model
            ->whereBetween('created_at', [$startDate, $endDate])
            ->orderBy('created_at', 'desc')
            ->get();
    }

    /**
     * Search organizations by name or slug
     */
    public function searchOrganizations(string $query, int $limit = 10): Collection
    {
        return $this->model
            ->where(function (Builder $subQuery) use ($query) {
                $subQuery->whereLike('name', '%'.$query.'%')
                    ->orWhereLike('slug', '%'.$query.'%');
            })
            ->limit($limit)
            ->get();
    }

    /**
     * Get organization settings
     */
    public function getSettings(Organization $organization): array
    {
        return $organization->settings ?? [];
    }

    /**
     * Check if slug is available
     */
    public function isSlugAvailable(string $slug, ?int $excludeId = null): bool
    {
        $query = $this->model->where('slug', $slug);

        if ($excludeId) {
            $query->where('id', '!=', $excludeId);
        }

        return ! $query->exists();
    }

    /**
     * Get filtered organizations with pagination
     */
    public function getFilteredOrganizations(?string $search = null, array $filters = [], string $sort = 'created_at', string $order = 'desc', int $perPage = 15, ?array $organizationIds = null): LengthAwarePaginator
    {
        $query = $this->model->newQuery();

        if ($organizationIds !== null) {
            $query->whereIn('id', $organizationIds);
        }

        // Apply search (using LIKE for SQLite compatibility)
        if ($search) {
            $query->where(function ($subQuery) use ($search) {
                $subQuery->whereLike('name', "%{$search}%")
                    ->orWhereLike('slug', "%{$search}%")
                    ->orWhereLike('description', "%{$search}%");
            });
        }

        // Apply filters
        if (isset($filters['is_active'])) {
            $query->where('is_active', filter_var($filters['is_active'], FILTER_VALIDATE_BOOLEAN));
        }

        if (! empty($filters['created_after'])) {
            $query->where('created_at', '>=', $filters['created_after']);
        }

        if (! empty($filters['created_before'])) {
            $query->where('created_at', '<=', $filters['created_before']);
        }

        $query->withCount(['organizationUsers as users_count', 'applications as applications_count']);

        // Apply sorting
        $query->orderBy($sort, $order)->orderBy('id', $order);

        return $query->paginate($perPage);
    }
}
