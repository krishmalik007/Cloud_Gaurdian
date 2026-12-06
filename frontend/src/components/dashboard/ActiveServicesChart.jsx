import React from 'react';
import { Bar } from 'react-chartjs-2';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  BarElement,
  Title,
  Tooltip,
  Legend
} from 'chart.js';
import { Card } from '../ui/Card';

ChartJS.register(
  CategoryScale,
  LinearScale,
  BarElement,
  Title,
  Tooltip,
  Legend
);

export default function ActiveServicesChart({ data = [], loading = false }) {
  const labels = data.map((item) => String(item.service || 'unknown').replace('.googleapis.com', '').replace('.amazonaws.com', ''));
  const counts = data.map((item) => item.count || 0);

  const chartData = {
    labels,
    datasets: [
      {
        label: 'Events',
        data: counts,
        backgroundColor: '#3B82F6',
        borderRadius: 6,
        barThickness: 18,
      },
    ],
  };

  const options = {
    indexAxis: 'y',
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { display: false },
      tooltip: {
        backgroundColor: '#111827',
        titleColor: '#FFFFFF',
        bodyColor: '#94A3B8',
        borderColor: 'rgba(255, 255, 255, 0.08)',
        borderWidth: 1,
        padding: 10,
        cornerRadius: 8,
      },
    },
    scales: {
      x: {
        grid: { color: 'rgba(255, 255, 255, 0.03)' },
        ticks: { color: '#64748B', font: { size: 10, family: 'Inter' }, precision: 0 },
      },
      y: {
        grid: { display: false },
        ticks: { color: '#94A3B8', font: { size: 10, family: 'Inter' } },
      },
    },
  };

  return (
    <Card title="Most Active Cloud Services" subtitle="Top cloud API services generating telemetry">
      <div className="h-64 relative mt-4">
        {loading ? (
          <div className="absolute inset-0 flex items-center justify-center bg-surface animate-pulse" />
        ) : !data || data.length === 0 ? (
          <div className="absolute inset-0 flex items-center justify-center text-xs text-text-muted">
            No cloud service activity recorded yet.
          </div>
        ) : (
          <Bar data={chartData} options={options} />
        )}
      </div>
    </Card>
  );
}
