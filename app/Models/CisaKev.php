<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasOne;

class CisaKev extends Model
{
    use HasFactory;

    protected $table = 'cisa_kevs';

    protected $fillable = [
        'cve_id',
        'vendor_project',
        'product',
        'vulnerability_name',
        'short_description',
        'required_action',
        'known_ransomware_campaign_use',
        'date_added',
        'due_date',
        'notes',
        'cwes',
    ];

    protected function casts(): array
    {
        return [
            'date_added' => 'date',
            'due_date' => 'date',
            'cwes' => 'array',
        ];
    }

    public function cve(): HasOne
    {
        return $this->hasOne(Cve::class, 'cve_id', 'cve_id');
    }
}
